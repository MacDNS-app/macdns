// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(not(panic = "unwind"))]
compile_error!("macdns-resolver requires panic=unwind: every extern \"C\" export relies on catch_unwind to return a sentinel");

mod agent_ffi;
pub mod blocklist;
pub mod blocklist_scheduler;
pub mod cache;
pub mod cache_persist;
mod captive_ffi;
pub mod config;
pub mod consensus;
pub mod dns64;
#[cfg(test)]
mod doh_repro;
#[cfg(test)]
mod doh_test_server;
mod domain_name;
pub mod forward;
pub mod hedge;
#[cfg(test)]
#[path = "../../../vendor/tests/transport.rs"]
mod hickory_transport_tests;
mod history;
mod http_transport_ffi;
mod license_ffi;
#[cfg(target_os = "macos")]
mod license_hardware_macos;
pub mod listener;
pub mod lmdb;
pub mod local_zones;
pub mod log_hooks;
mod maintenance;
pub mod network_profile;
pub mod overrides;
pub mod policy;
pub mod probe;
mod provider_transport;
mod provider_transport_trace;
pub mod providers;
mod proxy_control;
pub mod query;
pub mod rebinding;
pub mod runtime;
pub mod state;
pub mod stats;
#[cfg(test)]
pub(crate) mod test_dns_server;
pub mod zones;

pub use agent_ffi::{
    dns_agent_command_json, dns_agent_create, dns_agent_destroy, dns_agent_eval_json,
    dns_agent_free_json, dns_agent_set_host_callback, dns_agent_set_http_transport_callback,
};
pub use captive_ffi::{
    dns_captive_current_probe_generation, dns_captive_eval_json, dns_captive_force_recheck,
    dns_captive_free_json, dns_captive_get_status, dns_captive_invalidate_network,
    dns_captive_schedule_prep_retry, dns_captive_set_dhcp_refresh_callback,
    dns_captive_set_dhcp_servers, dns_captive_set_event_callback,
};
#[cfg(feature = "test-hooks")]
pub use captive_ffi::{
    dns_test_captive_set_intervals_ms, dns_test_captive_set_network_dns_probe_port,
    dns_test_captive_set_probe_url, dns_test_captive_set_warmup_ms,
};
pub use license_ffi::{
    dns_license_engine_command_json, dns_license_engine_create, dns_license_engine_destroy,
    dns_license_eval_json, dns_license_free_json,
};

use crate::cache::DnsCache;
use crate::forward::ForwardResolver;
use crate::lmdb::DomainName;
use crate::local_zones::LocalZones;
use crate::overrides::OverrideStore;
use crate::providers::ProviderPool;
#[cfg(test)]
use crate::runtime::block_on;
use crate::runtime::{process_block_on, process_runtime, TimedLock, TimedLockGuard};
use crate::state::{get_state, init_state, ModuleState};
use crate::zones::ForwardZones;
use arc_swap::ArcSwap;
use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, NS, PTR, TXT};
use hickory_proto::rr::{RData, RecordType};
use std::ffi::{CStr, CString};
use std::net::IpAddr;
use std::os::raw::{c_char, c_int, c_ushort};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const SHUTDOWN_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(3);
const DEFAULT_SHUTDOWN_DEADLINE_MS: u64 = 5_000;
const SESSION_SCOPE_GRACE_PERIOD: Duration = Duration::from_millis(500);
/// Window after `dns_init` publishes `Serving` during which captive detection
/// treats direct DoH failures as warm-up rather than DNS interception.
const RESOLVER_WARMUP_WINDOW: Duration = Duration::from_secs(15);

#[cfg(feature = "test-hooks")]
static TEST_WARMUP_OVERRIDE_MS: AtomicU64 = AtomicU64::new(u64::MAX);

#[cfg(feature = "test-hooks")]
pub(crate) fn set_test_warmup_override_ms(ms: u64) {
    TEST_WARMUP_OVERRIDE_MS.store(ms, Ordering::Release);
}

/// Deadline for the hourly `dns_snapshot_cache` call. Longer than the shutdown
/// budget because nothing waits on it, but bounded so a wedged runtime or a
/// slow disk cannot pin the caller thread for the rest of the hour.
const PERIODIC_SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10);

/// Return code for a snapshot the deadline abandoned. Distinct from the generic
/// `-1` so the host can tell "the write is too slow" from "persistence is
/// disabled".
const SNAPSHOT_TIMED_OUT: c_int = -2;

/// Return code for a snapshot refused because a previous writer still owns the
/// single flight. Distinct from `-1` so the host does not report an expected
/// coalesced tick as a failure.
const SNAPSHOT_BUSY: c_int = -3;

/// Outcome of one snapshot attempt: the join result of the blocking writer
/// wrapping the writer's own I/O result, where `None` means a newer cache
/// generation superseded the dump before publication.
type SnapshotAttempt = Result<std::io::Result<Option<usize>>, tokio::task::JoinError>;

/// Serialises `dns_init` and `dns_shutdown` setup/teardown transitions.
/// Backed by `TimedLock` so `dns_shutdown_with_timeout` can bound its wait
/// when `dns_init` is slow (e.g., cache restore) and hand off to the single
/// generation finalizer if the deadline expires.
static LIFECYCLE_LOCK: TimedLock = TimedLock::new();

fn lifecycle_lock() -> TimedLockGuard<'static> {
    LIFECYCLE_LOCK.lock()
}

/// Atomic lifecycle state machine. `LIFECYCLE_STATE` is always a leaf lock:
/// never acquire `LIFECYCLE_LOCK` or `commit_guard` while holding it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LifecycleState {
    Stopped,
    Initializing {
        generation: u64,
    },
    Serving {
        generation: u64,
        started_at: Instant,
    },
    Draining {
        generation: u64,
        finalizer_spawned: bool,
    },
}

static LIFECYCLE_STATE: Mutex<LifecycleState> = Mutex::new(LifecycleState::Stopped);
static LIFECYCLE_STATE_CONDVAR: Condvar = Condvar::new();

/// Monotonic session identity shared between `lib.rs` and `blocklist_scheduler`.
/// Starts at 1 so 0 unambiguously means "no active session".
static SESSION_COUNTER: AtomicU64 = AtomicU64::new(1);
static ACTIVE_SESSION_GENERATION: AtomicU64 = AtomicU64::new(0);
static BOUND_PORT: AtomicU16 = AtomicU16::new(0);

#[cfg(any(test, feature = "test-hooks"))]
static TEST_SHUTDOWN_DEADLINE_MS: AtomicU64 = AtomicU64::new(0);
#[cfg(any(test, feature = "test-hooks"))]
static TEST_INIT_RESTORE_DELAY_MS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static FINALIZER_RUNS_BY_GEN: OnceLock<Mutex<std::collections::HashMap<u64, usize>>> =
    OnceLock::new();
#[cfg(test)]
static TEARDOWN_EXECUTIONS_BY_GEN: OnceLock<Mutex<std::collections::HashMap<u64, usize>>> =
    OnceLock::new();
#[cfg(test)]
type PauseHook = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);
#[cfg(test)]
static DRAIN_WAKE_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
#[cfg(test)]
static TEST_SNAPSHOT_BEFORE_WRITE_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
#[cfg(test)]
static TEST_POLICY_BEFORE_DECODE_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
#[cfg(test)]
static TEST_POLICY_BEFORE_PUBLISH_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
#[cfg(test)]
static TEST_EPHEMERAL_BEFORE_DECODE_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
#[cfg(test)]
static TEST_EPHEMERAL_BEFORE_PUBLISH_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
/// Pauses `dns_notify_network_change` once it was admitted against a serving
/// generation, while it still holds `LIFECYCLE_LOCK`.
#[cfg(test)]
static TEST_NETWORK_CHANGE_AFTER_ADMISSION_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
/// Pauses `dns_notify_network_change` after it cleared the cache, before it
/// removes the dump.
#[cfg(test)]
static TEST_NETWORK_CHANGE_AFTER_CACHE_CLEAR_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
/// Pauses `dns_flush_cache` after it removed the dump, before it rebuilds the
/// upstreams of the session it captured.
#[cfg(test)]
static TEST_FLUSH_BEFORE_REBUILD_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
/// Pauses `dns_flush_cache` right after it captured the lifecycle, before it
/// clears the cache and removes the dump.
#[cfg(test)]
static TEST_FLUSH_AFTER_CAPTURE_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
/// Pauses `dns_notify_network_change` after its first log line, before it
/// waits for `LIFECYCLE_LOCK`.
#[cfg(test)]
static TEST_NETWORK_CHANGE_BEFORE_LOCK_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
/// Stands in for a host log callback that stalls inside a stop's first log line.
#[cfg(test)]
static TEST_SHUTDOWN_REQUESTED_HOOK: Mutex<Option<PauseHook>> = Mutex::new(None);
/// Pauses whoever is about to publish `Stopped` for the generation still
/// draining, the fast path or a finalizer alike. It reports the publishing
/// thread, and records how long it held publication back.
#[cfg(test)]
type PublicationHook = (
    std::sync::mpsc::SyncSender<std::thread::ThreadId>,
    std::sync::mpsc::Receiver<()>,
);
#[cfg(test)]
static TEST_SHUTDOWN_BEFORE_PUBLISH_HOOK: Mutex<Option<PublicationHook>> = Mutex::new(None);
#[cfg(test)]
static TEST_PUBLICATION_PAUSE: Mutex<Option<Duration>> = Mutex::new(None);

#[cfg(test)]
fn record_finalizer_run(generation: u64) {
    let map = FINALIZER_RUNS_BY_GEN.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|p| p.into_inner());
    *guard.entry(generation).or_insert(0) += 1;
    record_teardown_execution(generation);
}

#[cfg(test)]
fn finalizer_runs_for_generation(generation: u64) -> usize {
    let map = FINALIZER_RUNS_BY_GEN.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let guard = map.lock().unwrap_or_else(|p| p.into_inner());
    guard.get(&generation).copied().unwrap_or(0)
}

#[cfg(test)]
fn record_teardown_execution(generation: u64) {
    let map =
        TEARDOWN_EXECUTIONS_BY_GEN.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|p| p.into_inner());
    *guard.entry(generation).or_insert(0) += 1;
}

#[cfg(test)]
fn teardown_executions_for_generation(generation: u64) -> usize {
    let map =
        TEARDOWN_EXECUTIONS_BY_GEN.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
    let guard = map.lock().unwrap_or_else(|p| p.into_inner());
    guard.get(&generation).copied().unwrap_or(0)
}

#[cfg(test)]
fn maybe_pause_after_drain_wake<'a>(
    st: std::sync::MutexGuard<'a, LifecycleState>,
) -> std::sync::MutexGuard<'a, LifecycleState> {
    let hook = DRAIN_WAKE_HOOK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if let Some((woke_tx, resume_rx)) = hook {
        drop(st);
        let _ = woke_tx.send(());
        let _ = resume_rx.recv();
        return LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    }
    st
}

#[cfg(test)]
fn trigger_pause_hook(slot: &Mutex<Option<PauseHook>>) {
    let hook = slot.lock().unwrap_or_else(|p| p.into_inner()).take();
    if let Some((entered_tx, resume_rx)) = hook {
        let _ = entered_tx.send(());
        let _ = resume_rx.recv();
    }
}

#[cfg(test)]
fn pause_before_stopped_publication(generation: u64) {
    let publishes = matches!(
        *LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner()),
        LifecycleState::Draining { generation: g, .. }
            | LifecycleState::Initializing { generation: g }
            if g == generation
    );
    if !publishes {
        return;
    }
    let hook = TEST_SHUTDOWN_BEFORE_PUBLISH_HOOK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if let Some((entered_tx, resume_rx)) = hook {
        let paused = Instant::now();
        let _ = entered_tx.send(std::thread::current().id());
        let _ = resume_rx.recv();
        *TEST_PUBLICATION_PAUSE
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(paused.elapsed());
    }
}

fn default_shutdown_deadline_ms() -> u64 {
    #[cfg(any(test, feature = "test-hooks"))]
    {
        let override_ms = TEST_SHUTDOWN_DEADLINE_MS.load(Ordering::Acquire);
        if override_ms > 0 {
            return override_ms;
        }
    }
    DEFAULT_SHUTDOWN_DEADLINE_MS
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn set_shutdown_deadline_ms(ms: u64) {
    TEST_SHUTDOWN_DEADLINE_MS.store(ms, Ordering::Release);
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn set_init_restore_delay_ms(ms: u64) {
    TEST_INIT_RESTORE_DELAY_MS.store(ms, Ordering::Release);
}

#[cfg(feature = "test-hooks")]
static TEST_FINALIZER_HOLD: Mutex<bool> = Mutex::new(false);
#[cfg(feature = "test-hooks")]
static TEST_FINALIZER_HOLD_CONDVAR: Condvar = Condvar::new();

#[cfg(feature = "test-hooks")]
pub(crate) fn set_finalizer_hold(hold: bool) {
    *TEST_FINALIZER_HOLD
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = hold;
    TEST_FINALIZER_HOLD_CONDVAR.notify_all();
}

/// Parks a generation finalizer before it publishes `Stopped` while the test
/// hold is set, so a test keeps `Draining` for exactly as long as it needs.
/// The wait is bounded so a test that never releases cannot wedge the process.
fn wait_while_finalizer_held() {
    #[cfg(feature = "test-hooks")]
    {
        let held = TEST_FINALIZER_HOLD
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let _ = TEST_FINALIZER_HOLD_CONDVAR
            .wait_timeout_while(held, Duration::from_secs(30), |held| *held)
            .unwrap_or_else(|p| p.into_inner());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionLifecycleSnapshot {
    Stopped,
    Initializing(u64),
    Serving(u64),
    Draining(u64),
}

pub(crate) fn lifecycle_snapshot() -> SessionLifecycleSnapshot {
    snapshot_of(*LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner()))
}

fn snapshot_of(state: LifecycleState) -> SessionLifecycleSnapshot {
    match state {
        LifecycleState::Stopped => SessionLifecycleSnapshot::Stopped,
        LifecycleState::Initializing { generation } => {
            SessionLifecycleSnapshot::Initializing(generation)
        }
        LifecycleState::Serving { generation, .. } => SessionLifecycleSnapshot::Serving(generation),
        LifecycleState::Draining { generation, .. } => {
            SessionLifecycleSnapshot::Draining(generation)
        }
    }
}

/// The lifecycle a session-scoped call was admitted against. `Stopped`
/// carries the generation the next `dns_init` will take, so a stop and a
/// restart and a stop in between never look like the same `Stopped`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionAdmission {
    Stopped { next_generation: u64 },
    Serving(u64),
}

/// Classifies `expected_session` against the lifecycle: `0` is admitted only
/// while `Stopped`, `G > 0` only while `Serving(G)`. Callers classify before
/// waiting for any lock and compare the classification again once they hold
/// it, so a call made while `Draining` can never be admitted by the `Stopped`
/// it waited into.
pub(crate) fn session_admission(expected_session: u64) -> Option<SessionAdmission> {
    let st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    match *st {
        // `SESSION_COUNTER` advances only under `LIFECYCLE_STATE`.
        LifecycleState::Stopped if expected_session == 0 => Some(SessionAdmission::Stopped {
            next_generation: SESSION_COUNTER.load(Ordering::Acquire),
        }),
        LifecycleState::Serving { generation, .. }
            if expected_session > 0 && generation == expected_session =>
        {
            Some(SessionAdmission::Serving(generation))
        }
        _ => None,
    }
}

pub(crate) fn is_serving_session(expected_session: u64) -> bool {
    expected_session > 0
        && matches!(
            lifecycle_snapshot(),
            SessionLifecycleSnapshot::Serving(generation) if generation == expected_session
        )
}

pub(crate) fn is_initializing_or_serving_session(expected_session: u64) -> bool {
    expected_session > 0
        && matches!(
            lifecycle_snapshot(),
            SessionLifecycleSnapshot::Initializing(generation)
                | SessionLifecycleSnapshot::Serving(generation)
                if generation == expected_session
        )
}

/// Publishes `Stopped` only while `generation` is still the one draining or
/// initializing. The check runs under `LIFECYCLE_STATE` alone: a holder of
/// `LIFECYCLE_LOCK` must never delay publication past a shutdown deadline.
fn publish_stopped_if_generation(generation: u64) {
    #[cfg(test)]
    pause_before_stopped_publication(generation);
    let mut st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    match *st {
        LifecycleState::Draining { generation: g, .. }
        | LifecycleState::Initializing { generation: g }
            if g == generation =>
        {
            *st = LifecycleState::Stopped;
            ACTIVE_SESSION_GENERATION.store(0, Ordering::Release);
            BOUND_PORT.store(0, Ordering::Release);
            LIFECYCLE_STATE_CONDVAR.notify_all();
        }
        _ => {}
    }
}

/// Advanced by every `dns_init` that starts a new session and by every
/// `dns_shutdown` that ends one. `dns_flush_cache` and
/// `dns_notify_network_change` block on the runtime, so they can still be
/// running after a restart. They capture this generation next to the state
/// `Arc` and revalidate it before touching an artefact they no longer own.
/// Advancing on shutdown too covers the stop-to-init window, where the session
/// that admitted the work is gone and no new one exists yet.
static SESSION_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Reads the lifecycle and `SESSION_GENERATION`, the token a dump removal
/// carries, in one `LIFECYCLE_STATE` critical section. A stop claims
/// `Draining(G)` and advances the token in one such section too, so a caller
/// that sees `Serving(G)` here holds G's token. Read in two steps, the token
/// could be the one of the stop that retires G, and a removal made with it
/// would delete the dump that stop writes.
fn lifecycle_and_dump_token() -> (SessionLifecycleSnapshot, u64) {
    let st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    (snapshot_of(*st), SESSION_GENERATION.load(Ordering::Acquire))
}

/// The serving generation a flush captured and the scope its upstreams belong to.
type ServingSession = (u64, Arc<runtime::SessionScope>);

/// The session a flush rebuilds once `LIFECYCLE_LOCK` drops: the dump token,
/// the module state and the serving generation with its scope, all captured in
/// one hold of that lock.
type FlushRebuild = (u64, Arc<ModuleState>, ServingSession);

/// Clears the live cache and removes the dump in one hold of `LIFECYCLE_LOCK`,
/// and returns the lines to log once it drops and the session to rebuild.
///
/// The removal has to finish before the lock drops. A `dns_init` waiting on it
/// would otherwise restore the dump first, and a stop of the captured
/// generation would snapshot the uncleared cache, or, when forced, leave the
/// old dump in place. Neither can run while the lock is held: `dns_init` and
/// every shutdown snapshot take it first, and the epoch bump discards a
/// periodic or abandoned writer still in flight. So the dump on disk here
/// always predates the flush, and no token check applies to it.
///
/// A stop that already claimed `Draining` before the capture owns the dump it
/// is about to write, so the flush keeps it.
fn flush_cache_and_dump_under_lifecycle_lock() -> (Vec<ShutdownLine>, Option<FlushRebuild>) {
    const REASON: &str = "cache flush";
    let _lifecycle = lifecycle_lock();
    let (lifecycle, token) = lifecycle_and_dump_token();
    #[cfg(test)]
    trigger_pause_hook(&TEST_FLUSH_AFTER_CAPTURE_HOOK);
    let state = get_state();
    let mut lines = Vec::new();
    if let Some(s) = &state {
        lines.push(clear_live_cache(s, REASON));
    }
    let serving = match lifecycle {
        SessionLifecycleSnapshot::Serving(generation) => {
            lines.extend(delete_cache_dump(REASON));
            runtime::active_scope_for_session(generation).map(|scope| (generation, scope))
        }
        SessionLifecycleSnapshot::Stopped => {
            lines.extend(delete_cache_dump(REASON));
            None
        }
        SessionLifecycleSnapshot::Initializing(_) | SessionLifecycleSnapshot::Draining(_) => {
            lines.push((
                log::Level::Info,
                format!("resolver cache dump kept ({REASON}): the resolver is stopping"),
            ));
            None
        }
    };
    let rebuild = state
        .zip(serving)
        .map(|(state, serving)| (token, state, serving));
    (lines, rebuild)
}

/// What a long-running flush or network change captured: the dump token and
/// the module state, read in one hold of `LIFECYCLE_LOCK`.
#[cfg(test)]
fn capture_session() -> (u64, Option<Arc<ModuleState>>) {
    let _lifecycle = lifecycle_lock();
    let (_, token) = lifecycle_and_dump_token();
    (token, get_state())
}

/// Captures the active `Serving` session's generation, module state, and
/// generation-bound `SessionScope` under `LIFECYCLE_LOCK` so construction and
/// publication stay bound to one session.
///
/// The generation is read before waiting for the lock: a call made while no
/// generation serves (a restart in progress) fails, instead of applying to
/// whichever generation is serving once the lock frees.
fn capture_live_session_for_mutation() -> Option<(u64, Arc<ModuleState>, Arc<runtime::SessionScope>)>
{
    let gen_id = ACTIVE_SESSION_GENERATION.load(Ordering::Acquire);
    if gen_id == 0 {
        return None;
    }
    let _lifecycle = lifecycle_lock();
    if !is_serving_session(gen_id) {
        return None;
    }
    let state = get_state()?;
    let scope = runtime::active_scope_for_session(gen_id)?;
    Some((gen_id, state, scope))
}

fn session_is_current(generation: u64) -> bool {
    SESSION_GENERATION.load(Ordering::Acquire) == generation
}

/// Optional on-disk path for cache snapshots, set by `dns_set_cache_path`
/// before `dns_init`. Without a path the cache is in-memory only. It lives for
/// the whole process so `dns_shutdown` dumps to the same location `dns_init`
/// loaded from.
static CACHE_PATH: OnceLock<arc_swap::ArcSwapOption<PathBuf>> = OnceLock::new();
static CACHE_SNAPSHOT_EPOCH: AtomicU64 = AtomicU64::new(1);
static CACHE_SNAPSHOT_ATTEMPT: AtomicU64 = AtomicU64::new(0);
static CACHE_DUMP_LOCK: TimedLock = TimedLock::new();
#[cfg(test)]
static SHUTDOWN_SNAPSHOT_ATTEMPTS: AtomicU64 = AtomicU64::new(0);
#[cfg(test)]
static SNAPSHOT_TMP_NAMES: Mutex<Vec<String>> = Mutex::new(Vec::new());
static PROXY_BYPASS_REQUESTED: AtomicBool = AtomicBool::new(true);
/// Location of `query-history.sqlite`, set by `dns_set_history_path` and
/// handed to the history store on every `dns_configure_history`.
static HISTORY_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

pub(crate) fn proxy_interception_ready() -> bool {
    !PROXY_BYPASS_REQUESTED.load(Ordering::Acquire)
}

fn set_proxy_bypass_requested(requested: bool) {
    PROXY_BYPASS_REQUESTED.store(requested, Ordering::Release);
}

#[cfg(test)]
fn set_proxy_bypass_requested_for_test(requested: bool) {
    set_proxy_bypass_requested(requested);
}

fn cache_path_slot() -> &'static arc_swap::ArcSwapOption<PathBuf> {
    CACHE_PATH.get_or_init(arc_swap::ArcSwapOption::empty)
}

fn current_cache_path() -> Option<Arc<PathBuf>> {
    cache_path_slot().load_full()
}

fn cache_dump_lock() -> TimedLockGuard<'static> {
    CACHE_DUMP_LOCK.lock()
}

/// Single-flight ownership of the cache writer.
///
/// The FFI deadline only abandons the *wait*. The `spawn_blocking` closure keeps
/// running and still publishes through the epoch check. Releasing ownership when
/// the FFI call returns would let the next tick start a second writer of the
/// same epoch, and the two would race on the final rename, where the older one
/// can win and publish the staler dump. The guard is therefore moved into the
/// blocking closure and drops only when that closure finishes.
static SNAPSHOT_WRITER_ACTIVE: AtomicBool = AtomicBool::new(false);

struct SnapshotWriterGuard;

impl SnapshotWriterGuard {
    fn try_acquire() -> Option<Self> {
        if SNAPSHOT_WRITER_ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(Self)
        } else {
            None
        }
    }
}

impl Drop for SnapshotWriterGuard {
    fn drop(&mut self) {
        SNAPSHOT_WRITER_ACTIVE.store(false, Ordering::Release);
    }
}

/// Builds the temp-file name for one snapshot attempt.
///
/// The epoch alone is not unique: it advances only on `dns_init` and cache
/// invalidation, and the temp file is opened with `create(true).truncate(true)`,
/// so two snapshots in the same epoch would truncate the same inode and one
/// could publish a partial dump. The per-attempt counter gives every write a
/// private file. The publication lock still decides which finished file wins
/// the rename.
fn next_snapshot_tmp_name(tmp_extension: &str, epoch: u64) -> String {
    let attempt = CACHE_SNAPSHOT_ATTEMPT.fetch_add(1, Ordering::Relaxed);
    let name = format!("{tmp_extension}.{epoch}.{attempt}");
    #[cfg(test)]
    SNAPSHOT_TMP_NAMES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(name.clone());
    name
}

/// Writes a cache snapshot without holding the publication lock across the
/// expensive work.
///
/// Serialization, compression, and fsync run lock-free so a snapshot that
/// shutdown abandoned after its timeout can never block the next `dns_init`.
/// The publication lock covers only the epoch check and the atomic rename, and
/// a snapshot from a superseded epoch is discarded instead of published.
fn snapshot_cache_blocking(
    cache: Arc<DnsCache>,
    path: PathBuf,
    tmp_extension: String,
    epoch: u64,
) -> std::io::Result<Option<usize>> {
    let unique_tmp = next_snapshot_tmp_name(&tmp_extension, epoch);
    crate::cache_persist::snapshot_to_path_sync_guarded(
        &cache,
        &path,
        &unique_tmp,
        |tmp, target| {
            let _dump = cache_dump_lock();
            if CACHE_SNAPSHOT_EPOCH.load(Ordering::Acquire) != epoch {
                return Ok(false);
            }
            std::fs::rename(tmp, target)?;
            Ok(true)
        },
    )
}

/// Reads a C string into an owned `String`. Returns `None` when the pointer is
/// null or the bytes are not valid UTF-8, which callers report as invalid input
/// so a buggy host cannot cause UB at the deref site.
///
/// # Safety
/// `ptr` must either be null or a valid, NUL-terminated UTF-8 C
/// string for the call duration.
unsafe fn cstr_to_string(ptr: *const c_char) -> Option<String> {
    if ptr.is_null() {
        return None;
    }
    // SAFETY: caller contract guarantees non-null + NUL-terminated.
    unsafe { CStr::from_ptr(ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

/// Panic guard for `c_int` entrypoints whose failure sentinel is `0`.
///
/// `name` is logged on the panic path. Without it the agent sees an ordinary
/// failure return, indistinguishable from a rejected argument, and the panic
/// leaves no trace.
fn catch_ffi_panic(name: &'static str, operation: impl FnOnce() -> c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        log::error!("{}: panic", name);
        0
    })
}

pub(crate) fn dns_init_in_process(port: u16) -> bool {
    dns_init_guarded(port) == 1
}

#[no_mangle]
pub extern "C" fn dns_init(port: c_ushort) -> c_int {
    catch_ffi_panic("dns_init", || dns_init_guarded(port))
}

fn dns_init_guarded(port: c_ushort) -> c_int {
    install_ffi_logger();
    log_hooks::install_panic_hook();

    // Fast-path refusal during `Draining` so callers do not block on an
    // active teardown finalizer.
    if matches!(
        *LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner()),
        LifecycleState::Draining { .. }
    ) {
        log::warn!("resolver is draining; refusing dns_init");
        return 0;
    }

    let lifecycle = lifecycle_lock();
    let claim = {
        let mut st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
        match *st {
            LifecycleState::Serving { .. } => Err(1),
            LifecycleState::Draining { .. } => Err(0),
            LifecycleState::Initializing { .. } => Err(-1),
            LifecycleState::Stopped => {
                let gen_id = SESSION_COUNTER.fetch_add(1, Ordering::AcqRel);
                *st = LifecycleState::Initializing { generation: gen_id };
                Ok(gen_id)
            }
        }
    };
    // Refusals are logged after both locks drop: the host log callback runs
    // synchronously, and a stop with a deadline waits on `LIFECYCLE_STATE`.
    let generation = match claim {
        Ok(generation) => generation,
        Err(refusal) => {
            drop(lifecycle);
            return match refusal {
                1 => {
                    log::info!("resolver already initialized; dns_init is idempotent");
                    1
                }
                0 => {
                    log::warn!("resolver is draining; refusing dns_init");
                    0
                }
                _ => {
                    log::warn!("resolver already initializing; refusing duplicate dns_init");
                    0
                }
            };
        }
    };
    let _lifecycle = lifecycle;

    catch_unwind(AssertUnwindSafe(|| dns_init_inner(port, generation))).unwrap_or_else(|_| {
        log::error!("dns_init: panic; cleaning up partial init");
        cleanup_aborted_init(generation);
        0
    })
}

fn cleanup_aborted_init(generation: u64) {
    {
        let _dump = cache_dump_lock();
        crate::state::clear_state();
    }
    let closing_rt_id = runtime::active_scope().map(|s| s.runtime_id());
    probe::close_session(closing_rt_id);
    blocklist_scheduler::stop();
    runtime::stop_runtime(Duration::from_secs(2));
    // Only transition `Initializing { generation } -> Stopped`. If a concurrent
    // shutdown already claimed `Draining { generation }`, that shutdown/finalizer
    // owns the transition to `Stopped`.
    let mut st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    if matches!(*st, LifecycleState::Initializing { generation: g } if g == generation) {
        *st = LifecycleState::Stopped;
        ACTIVE_SESSION_GENERATION.store(0, Ordering::Release);
        BOUND_PORT.store(0, Ordering::Release);
        LIFECYCLE_STATE_CONDVAR.notify_all();
    }
}

/// Caller must hold `LIFECYCLE_LOCK` and have transitioned `LIFECYCLE_STATE`
/// to `Initializing { generation }`.
fn dns_init_inner(port: c_ushort, generation: u64) -> c_int {
    set_proxy_bypass_requested(true);
    proxy_control::clear();
    {
        let _dump = cache_dump_lock();
        CACHE_SNAPSHOT_EPOCH.fetch_add(1, Ordering::AcqRel);
    }
    SESSION_GENERATION.fetch_add(1, Ordering::AcqRel);

    let Ok(scope) = runtime::start_session_runtime_for_generation(generation) else {
        cleanup_aborted_init(generation);
        return 0;
    };

    let bound = scope.block_on(async move {
        const EPHEMERAL_BIND_ATTEMPTS: usize = 8;
        let max_attempts = if port == 0 {
            EPHEMERAL_BIND_ATTEMPTS
        } else {
            1
        };
        let mut last_err = None;
        for attempt in 0..max_attempts {
            let v4_udp_bind = format!("127.0.0.1:{}", port);
            let udp4 = match tokio::net::UdpSocket::bind(&v4_udp_bind).await {
                Ok(s) => s,
                Err(e) => {
                    log::error!("UDP bind {} failed: {}", v4_udp_bind, e);
                    return Err(e);
                }
            };
            let actual_port = udp4.local_addr()?.port();
            let v4_tcp_bind = format!("127.0.0.1:{}", actual_port);
            let tcp4 = match tokio::net::TcpListener::bind(&v4_tcp_bind).await {
                Ok(l) => l,
                Err(e)
                    if port == 0
                        && e.kind() == std::io::ErrorKind::AddrInUse
                        && attempt + 1 < max_attempts =>
                {
                    log::debug!(
                        "TCP bind {} failed with AddrInUse on ephemeral attempt {}; retrying",
                        v4_tcp_bind,
                        attempt + 1
                    );
                    last_err = Some(e);
                    continue;
                }
                Err(e) => {
                    log::error!("TCP bind {} failed: {}", v4_tcp_bind, e);
                    return Err(e);
                }
            };
            let v6_bind = format!("[::1]:{}", actual_port);
            let udp6 = match tokio::net::UdpSocket::bind(&v6_bind).await {
                Ok(s) => Some(s),
                Err(e) => {
                    log::warn!(
                        "UDP bind {} failed (v6 UDP listener disabled): {}",
                        v6_bind,
                        e
                    );
                    None
                }
            };
            let tcp6 = match tokio::net::TcpListener::bind(&v6_bind).await {
                Ok(l) => Some(l),
                Err(e) => {
                    log::warn!("TCP bind {} failed (v6 listener disabled): {}", v6_bind, e);
                    None
                }
            };
            return Ok::<_, std::io::Error>((udp4, tcp4, udp6, tcp6));
        }
        Err(last_err.unwrap_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                "failed to bind matching UDP+TCP ephemeral port",
            )
        }))
    });
    let (udp_sock, tcp_lst, udp_sock_v6, tcp_lst_v6) = match bound {
        Ok(Ok(pair)) => pair,
        _ => {
            cleanup_aborted_init(generation);
            return 0;
        }
    };

    let actual_v4_port = udp_sock.local_addr().map(|a| a.port()).unwrap_or(port);
    let v4_addr = udp_sock
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or_else(|_| "?".into());
    let listener_addrs = match (udp_sock_v6.as_ref(), tcp_lst_v6.as_ref()) {
        (Some(u6), Some(_)) => {
            let v6_addr = u6
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|_| "?".into());
            format!("{}, {}", v4_addr, v6_addr)
        }
        _ => v4_addr,
    };
    log::info!("resolver listening on {} (UDP+TCP)", listener_addrs);

    let pool = Arc::new(ProviderPool::new_with_scope(Arc::clone(&scope)));
    let cache = Arc::new(DnsCache::new(209_715_200));
    let overrides = Arc::new(OverrideStore::new());
    let zones = Arc::new(ForwardZones::new());
    let local_zones = Arc::new(LocalZones::new());
    let forward: ArcSwap<Option<Arc<ForwardResolver>>> = ArcSwap::from_pointee(None);

    if let Some(path) = current_cache_path() {
        let cache_for_restore = cache.clone();
        let path_clone = path.as_ref().clone();
        let display = path_clone.display().to_string();
        match scope.block_on(async move {
            crate::cache_persist::restore_from_path(&cache_for_restore, &path_clone).await
        }) {
            Ok(Ok(n)) => log::info!("resolver cache restored {} entries from {}", n, display),
            Ok(Err(e)) => log::warn!("resolver cache restore failed: {}", e),
            Err(e) => log::warn!("resolver cache restore block_on failed: {}", e),
        }
    } else {
        log::warn!("resolver cache path not configured — restore skipped (persistence disabled)");
    }

    #[cfg(any(test, feature = "test-hooks"))]
    {
        let delay_ms = TEST_INIT_RESTORE_DELAY_MS.load(Ordering::Acquire);
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms));
        }
    }

    // If a concurrent `dns_shutdown_with_timeout` claimed `Initializing(G) -> Draining(G)`
    // while `dns_init` held `LIFECYCLE_LOCK`, abort startup before exposing listeners
    // or publishing `Serving`. That stop reports the abort once it released
    // `LIFECYCLE_LOCK`, which this call holds.
    let claimed_by_shutdown = matches!(
        *LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner()),
        LifecycleState::Draining { generation: g, .. } if g == generation
    );
    if claimed_by_shutdown {
        drop((udp_sock, tcp_lst, udp_sock_v6, tcp_lst_v6));
        cleanup_aborted_init(generation);
        return 0;
    }

    blocklist_scheduler::activate_session(generation);

    let state = {
        let _dump = cache_dump_lock();
        init_state(ModuleState {
            pool,
            cache,
            policy: arc_swap::ArcSwap::from_pointee(crate::policy::RuntimePolicySnapshot {
                overrides,
                zones,
            }),
            ephemeral_zones: arc_swap::ArcSwap::from_pointee(std::sync::Arc::new(
                crate::zones::ForwardZones::new(),
            )),
            local_zones,
            forward,
            forward_generation: AtomicU64::new(0),
            network: Arc::new(crate::network_profile::NetworkProfileStore::new()),
        })
    };

    let token = scope.cancel_token();
    let t_udp = token.clone();
    let t_tcp = token.clone();
    let _ = scope.spawn(async move {
        listener::run_udp(udp_sock, t_udp).await;
    });
    let _ = scope.spawn(async move {
        listener::run_tcp(tcp_lst, t_tcp).await;
    });
    if let Some(udp6) = udp_sock_v6 {
        let t = token.clone();
        let _ = scope.spawn(async move {
            listener::run_udp(udp6, t).await;
        });
    }
    if let Some(tcp6) = tcp_lst_v6 {
        let t = token.clone();
        let _ = scope.spawn(async move {
            listener::run_tcp(tcp6, t).await;
        });
    }
    state.pool.spawn_keepalive(token.clone());
    let prefetch_state = state.clone();
    let prefetch_cancel = token.clone();
    let _ = scope.spawn(async move {
        query::run_prefetch_loop(prefetch_state, prefetch_cancel).await;
    });

    let mut st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    match *st {
        LifecycleState::Initializing { generation: g } if g == generation => {
            *st = LifecycleState::Serving {
                generation,
                started_at: Instant::now(),
            };
            ACTIVE_SESSION_GENERATION.store(generation, Ordering::Release);
            BOUND_PORT.store(actual_v4_port, Ordering::Release);
            1
        }
        _ => {
            // Concurrent shutdown claimed `Draining(generation)` right before
            // publication; leave cleanup to the shutdown/finalizer waiting on
            // `LIFECYCLE_LOCK`.
            0
        }
    }
}

/// A line reported once `LIFECYCLE_LOCK` drops. The host log callback runs
/// synchronously, so neither a stop nor a flush calls it under that lock.
type ShutdownLine = (log::Level, String);

fn log_shutdown_line((level, line): ShutdownLine) {
    log::log!(level, "{}", line);
}

/// The line a stop that claimed an initializing generation reports for the
/// `dns_init` it aborted. That `dns_init` holds `LIFECYCLE_LOCK` when it sees
/// the claim, so the stop logs it instead.
fn init_aborted_line(claimed_initializing: bool, generation: u64) -> Option<ShutdownLine> {
    claimed_initializing.then(|| {
        (
            log::Level::Info,
            format!("dns_init aborted: concurrent shutdown claimed generation {generation}"),
        )
    })
}

/// Writes the shutdown snapshot, or skips it when `skip_snapshot` is set, and
/// returns the line that reports the outcome. Callers run it under
/// `LIFECYCLE_LOCK` and log the line after that lock drops.
fn shutdown_snapshot_until(skip_snapshot: bool, deadline: Instant) -> ShutdownLine {
    use log::Level::{Info, Warn};
    if skip_snapshot {
        return (
            Info,
            "resolver cache snapshot skipped for forced shutdown".into(),
        );
    }
    let expired = || {
        (
            Warn,
            "resolver cache snapshot skipped: shutdown deadline already expired".to_owned(),
        )
    };
    if deadline.saturating_duration_since(Instant::now()).is_zero() {
        return expired();
    }
    let captured = {
        let Some(_dump) = CACHE_DUMP_LOCK.try_lock_until(deadline) else {
            return (
                Warn,
                "resolver cache snapshot skipped: cache dump lock remained held past shutdown deadline"
                    .into(),
            );
        };
        (
            current_cache_path(),
            get_state(),
            SnapshotWriterGuard::try_acquire(),
            CACHE_SNAPSHOT_EPOCH.load(Ordering::Acquire),
        )
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return expired();
    }
    match captured {
        (Some(path), Some(state), Some(writer), epoch) => {
            #[cfg(test)]
            SHUTDOWN_SNAPSHOT_ATTEMPTS.fetch_add(1, Ordering::AcqRel);
            let cache = state.cache.clone();
            let path_buf = path.as_ref().clone();
            let display = path_buf.display().to_string();
            let tmp_extension = format!("dump.shutdown-{epoch}.tmp");
            let effective_budget = remaining.min(SHUTDOWN_SNAPSHOT_TIMEOUT);
            match process_block_on(async move {
                tokio::time::timeout(effective_budget, async move {
                    cache.flush_pending().await;
                    tokio::task::spawn_blocking(move || {
                        let _writer = writer;
                        snapshot_cache_blocking(cache, path_buf, tmp_extension, epoch)
                    })
                    .await
                })
                .await
            }) {
                Ok(Ok(Ok(Ok(Some(n))))) => (
                    Info,
                    format!("resolver cache snapshot wrote {n} entries to {display}"),
                ),
                Ok(Ok(Ok(Ok(None)))) => (
                    Info,
                    "resolver cache snapshot skipped because a newer cache generation exists"
                        .into(),
                ),
                Ok(Ok(Ok(Err(e)))) => (Warn, format!("resolver cache snapshot failed: {e}")),
                Ok(Ok(Err(e))) => (Warn, format!("resolver cache snapshot task failed: {e}")),
                Ok(Err(_)) => (
                    Warn,
                    format!(
                        "resolver cache snapshot timed out after {effective_budget:?}; shutdown continuing"
                    ),
                ),
                Err(e) => (Warn, format!("resolver cache snapshot block_on failed: {e}")),
            }
        }
        (None, ..) => (
            Warn,
            "resolver cache path not configured — shutdown snapshot skipped".into(),
        ),
        (_, None, _, _) => (
            Warn,
            "resolver state already cleared — shutdown snapshot skipped".into(),
        ),
        (_, _, None, _) => (
            Warn,
            "resolver cache snapshot still running from a previous call — shutdown snapshot skipped"
                .into(),
        ),
    }
}

fn mark_finalizer_spawned(generation: u64) {
    let mut st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    if let LifecycleState::Draining {
        generation: g,
        finalizer_spawned,
    } = &mut *st
    {
        if *g == generation {
            *finalizer_spawned = true;
        }
    }
}

fn spawn_generation_finalizer(
    generation: u64,
    retired: bool,
    pending_drop: Option<(
        Arc<crate::runtime::SessionScope>,
        std::sync::mpsc::Receiver<()>,
    )>,
    pending_flush: Option<history::PendingHistoryFlush>,
) {
    mark_finalizer_spawned(generation);
    process_runtime().spawn_blocking(move || {
        #[cfg(test)]
        record_finalizer_run(generation);
        // (a) Complete generation retirement if the commit guard was held past the deadline.
        if !retired {
            blocklist_scheduler::retire_generation();
        }
        // (b) Ensure session scope is aborted and `drop(session_rt)` finished.
        if let Some((scope, drop_rx)) = pending_drop {
            scope.abort_all();
            let _ = drop_rx.recv();
        }
        // (c) ONLY AFTER (b), await real history writer acknowledgement so every
        // lookup emitted by session listeners is durable before `Stopped (0)`.
        match pending_flush {
            Some(pending) => {
                let _ = pending.wait_until_acknowledged();
            }
            None => {
                if let history::FlushWaitOutcome::Pending(pending) =
                    history::begin_flush_wait(Duration::ZERO)
                {
                    let _ = pending.wait_until_acknowledged();
                }
            }
        }
        // (d) Publish `Stopped` for generation `generation` and notify waiters,
        // after the last line: the Agent may exit as soon as it sees `Stopped`.
        wait_while_finalizer_held();
        log::info!("resolver shutdown complete (finalizer)");
        publish_stopped_if_generation(generation);
    });
}

pub(crate) fn dns_shutdown_with_timeout_in_process(skip_snapshot: bool, timeout_ms: u64) -> bool {
    dns_shutdown_with_timeout_inner(skip_snapshot, timeout_ms) == 1
}

#[no_mangle]
pub extern "C" fn dns_shutdown(skip_snapshot: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        dns_shutdown_with_timeout_inner(skip_snapshot != 0, default_shutdown_deadline_ms())
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_shutdown: panic");
        -1
    })
}

#[no_mangle]
pub extern "C" fn dns_shutdown_with_timeout(skip_snapshot: c_int, timeout_ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        dns_shutdown_with_timeout_inner(skip_snapshot != 0, timeout_ms)
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_shutdown_with_timeout: panic");
        -1
    })
}

/// The Agent exits right after a stop returns `1`. Every path here and in the
/// generation finalizers logs its last line before it publishes `Stopped`, and
/// never under `LIFECYCLE_LOCK`, `LIFECYCLE_STATE` or the scheduler slot, so
/// a caller that sees `Stopped` has already had every line delivered.
fn dns_shutdown_with_timeout_inner(skip_snapshot: bool, timeout_ms: u64) -> c_int {
    let shutdown_deadline = Instant::now() + Duration::from_millis(timeout_ms);
    // Step 1: claim `Serving(G) -> Draining(G)` before anything that can stall,
    // such as the host log callback. A stop that stalled before its claim
    // could otherwise wake up after a restart and drain the next generation.
    // Overlapping stops for `G` join strictly `G` and touch nothing after it.
    let (claimed_gen, claimed_initializing) = {
        let mut st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
        loop {
            match *st {
                LifecycleState::Stopped => {
                    // Cleared while holding `LIFECYCLE_STATE`, so a `dns_init`
                    // that follows and the session it installs stay untouched.
                    set_proxy_bypass_requested(true);
                    proxy_control::clear();
                    return 1;
                }
                LifecycleState::Draining { generation: g, .. } => {
                    let remaining = shutdown_deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return 0;
                    }
                    let (guard, wait_res) = LIFECYCLE_STATE_CONDVAR
                        .wait_timeout(st, remaining)
                        .unwrap_or_else(|p| p.into_inner());
                    st = guard;
                    #[cfg(test)]
                    {
                        st = maybe_pause_after_drain_wake(st);
                    }
                    match *st {
                        LifecycleState::Draining {
                            generation: cur, ..
                        } if cur == g => {
                            if wait_res.timed_out() {
                                return 0;
                            }
                        }
                        _ => return 1,
                    }
                }
                LifecycleState::Serving { generation: g, .. }
                | LifecycleState::Initializing { generation: g } => {
                    let initializing = matches!(*st, LifecycleState::Initializing { .. });
                    *st = LifecycleState::Draining {
                        generation: g,
                        finalizer_spawned: false,
                    };
                    ACTIVE_SESSION_GENERATION.store(0, Ordering::Release);
                    BOUND_PORT.store(0, Ordering::Release);
                    SESSION_GENERATION.fetch_add(1, Ordering::AcqRel);
                    break (g, initializing);
                }
            }
        }
    };

    // Step 2: engage bypass and clear the HMAC session. `Draining(claimed_gen)`
    // blocks any `dns_init` until this stop publishes `Stopped`, so this cannot
    // reach a later session. The agent's fail-safe stop path calls
    // `ResolverModule.stop()` without disconnecting the control XPC link first,
    // so the session has to be dropped here too. Idempotent: the normal Swift
    // clear stays safe.
    set_proxy_bypass_requested(true);
    proxy_control::clear();
    log::debug!(
        "resolver shutdown requested (generation={}, timeout_ms={}, config_core={})",
        claimed_gen,
        timeout_ms,
        macdns_config::crate_version()
    );
    #[cfg(test)]
    trigger_pause_hook(&TEST_SHUTDOWN_REQUESTED_HOOK);
    let init_aborted = init_aborted_line(claimed_initializing, claimed_gen);

    // Step 3: Acquire `LIFECYCLE_LOCK` bounded by `shutdown_deadline`.
    let Some(lifecycle_guard) = LIFECYCLE_LOCK.try_lock_until(shutdown_deadline) else {
        // `dns_init` still holds `LIFECYCLE_LOCK` past `shutdown_deadline`.
        // Hand off teardown to the single generation finalizer and return Draining (0).
        mark_finalizer_spawned(claimed_gen);
        process_runtime().spawn_blocking(move || {
            #[cfg(test)]
            record_finalizer_run(claimed_gen);
            let guard = lifecycle_lock();
            let snapshot_line =
                shutdown_snapshot_until(skip_snapshot, Instant::now() + SHUTDOWN_SNAPSHOT_TIMEOUT);
            let session = runtime::take_session_runtime();
            if let Some(ref s) = session {
                s.into_scope_close();
            }
            probe::close_session(session.as_ref().map(|s| s.scope_runtime_id()));
            {
                let _dump = cache_dump_lock();
                crate::state::clear_state();
            }
            let scheduler_aborted = blocklist_scheduler::abort_scheduler_task();
            drop(guard);
            if let Some(line) = init_aborted {
                log_shutdown_line(line);
            }
            log_shutdown_line(snapshot_line);
            blocklist_scheduler::log_scheduler_stopped(scheduler_aborted);

            blocklist_scheduler::retire_generation();
            if let Some(session) = session {
                let (session_rt, scope) = session.into_parts();
                scope.close();
                if !scope.wait_until_empty(SESSION_SCOPE_GRACE_PERIOD) {
                    scope.abort_all();
                }
                drop(session_rt);
            }
            if let history::FlushWaitOutcome::Pending(pending) =
                history::begin_flush_wait(Duration::ZERO)
            {
                let _ = pending.wait_until_acknowledged();
            }
            wait_while_finalizer_held();
            log::info!("resolver shutdown complete (init-contention finalizer)");
            publish_stopped_if_generation(claimed_gen);
        });
        return 0;
    };

    // Step 4: snapshot (or skip it for a forced stop). Its line is logged once
    // `LIFECYCLE_LOCK` drops.
    let snapshot_line = shutdown_snapshot_until(skip_snapshot, shutdown_deadline);

    // Step 5: Close session scope, reset probe clients, clear state (bounded by
    // `shutdown_deadline` on `CACHE_DUMP_LOCK`), abort scheduler loop, retire
    // generation (timed), and drop `session_rt`.
    let session = runtime::take_session_runtime();
    if let Some(ref s) = session {
        s.into_scope_close();
    }
    probe::close_session(session.as_ref().map(|s| s.scope_runtime_id()));
    let Some(dump_guard) = CACHE_DUMP_LOCK.try_lock_until(shutdown_deadline) else {
        let scheduler_aborted = blocklist_scheduler::abort_scheduler_task();
        drop(lifecycle_guard);
        if let Some(line) = init_aborted {
            log_shutdown_line(line);
        }
        log_shutdown_line(snapshot_line);
        blocklist_scheduler::log_scheduler_stopped(scheduler_aborted);
        mark_finalizer_spawned(claimed_gen);
        process_runtime().spawn_blocking(move || {
            #[cfg(test)]
            record_finalizer_run(claimed_gen);
            {
                let _dump = cache_dump_lock();
                crate::state::clear_state();
            }
            blocklist_scheduler::retire_generation();
            if let Some(session) = session {
                let (session_rt, scope) = session.into_parts();
                scope.close();
                if !scope.wait_until_empty(SESSION_SCOPE_GRACE_PERIOD) {
                    scope.abort_all();
                }
                drop(session_rt);
            }
            if let history::FlushWaitOutcome::Pending(pending) =
                history::begin_flush_wait(Duration::ZERO)
            {
                let _ = pending.wait_until_acknowledged();
            }
            wait_while_finalizer_held();
            log::info!("resolver shutdown complete (cache-dump-contention finalizer)");
            publish_stopped_if_generation(claimed_gen);
        });
        return 0;
    };
    crate::state::clear_state();
    drop(dump_guard);
    let scheduler_aborted = blocklist_scheduler::abort_scheduler_task();
    // Release `LIFECYCLE_LOCK` now that state & session slot are taken;
    // `LIFECYCLE_STATE == Draining(claimed_gen)` prevents any concurrent `dns_init`.
    drop(lifecycle_guard);
    if let Some(line) = init_aborted {
        log_shutdown_line(line);
    }
    log_shutdown_line(snapshot_line);
    blocklist_scheduler::log_scheduler_stopped(scheduler_aborted);

    let retired = blocklist_scheduler::try_retire_generation_until(shutdown_deadline);

    let pending_drop = if let Some(session) = session {
        let (session_rt, scope) = session.into_parts();
        scope.close();
        let remaining = shutdown_deadline.saturating_duration_since(Instant::now());
        let grace = SESSION_SCOPE_GRACE_PERIOD.min(remaining);
        if !scope.wait_until_empty(grace) {
            scope.abort_all();
            let after_grace = shutdown_deadline.saturating_duration_since(Instant::now());
            let _ = scope.wait_until_empty(after_grace.min(Duration::from_millis(50)));
        }
        let (drop_tx, drop_rx) = std::sync::mpsc::sync_channel::<()>(1);
        process_runtime().spawn_blocking(move || {
            drop(session_rt);
            let _ = drop_tx.send(());
        });
        let remaining = shutdown_deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            match drop_rx.try_recv() {
                Ok(()) => None,
                Err(_) => Some((scope, drop_rx)),
            }
        } else {
            match drop_rx.recv_timeout(remaining) {
                Ok(()) => None,
                Err(_) => Some((scope, drop_rx)),
            }
        }
    } else {
        None
    };

    // Step 6: ONLY when `retire_generation` AND `session.tracker` + `drop(session_rt)`
    // ALL completed within `shutdown_deadline`, emit the final history flush so no
    // listener producer can enqueue events after `Control::Flush`.
    if retired && pending_drop.is_none() {
        let remaining = shutdown_deadline.saturating_duration_since(Instant::now());
        match history::begin_flush_wait(remaining) {
            history::FlushWaitOutcome::Completed { ok } => {
                if !ok {
                    log::warn!("lookup history: shutdown flush completed with write error");
                }
                #[cfg(test)]
                record_teardown_execution(claimed_gen);
                log::info!("resolver shutdown complete");
                publish_stopped_if_generation(claimed_gen);
                return 1;
            }
            history::FlushWaitOutcome::WriterGone => {
                #[cfg(test)]
                record_teardown_execution(claimed_gen);
                log::info!("resolver shutdown complete");
                publish_stopped_if_generation(claimed_gen);
                return 1;
            }
            history::FlushWaitOutcome::Pending(pending) => {
                spawn_generation_finalizer(claimed_gen, true, None, Some(pending));
                return 0;
            }
        }
    }

    // Step 7: Some part of Step 5 exceeded `shutdown_deadline`. Transfer
    // remaining work to the single finalizer and return Draining (0) now.
    spawn_generation_finalizer(claimed_gen, retired, pending_drop, None);
    0
}

/// Returns the resolver lifecycle state: `0` Stopped, `1` Serving (or
/// Initializing), `2` Draining, `-1` on panic.
#[no_mangle]
pub extern "C" fn dns_lifecycle_state() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        match *LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner()) {
            LifecycleState::Stopped => 0,
            LifecycleState::Initializing { .. } | LifecycleState::Serving { .. } => 1,
            LifecycleState::Draining { .. } => 2,
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_lifecycle_state: panic");
        -1
    })
}

pub(crate) fn dns_wait_until_stopped_in_process(timeout_ms: u64) -> bool {
    wait_until_stopped_inner(timeout_ms) == 1
}

fn wait_until_stopped_inner(timeout_ms: u64) -> c_int {
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);
    let mut st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    loop {
        match *st {
            LifecycleState::Stopped => return 1,
            LifecycleState::Draining { .. } => {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return 0;
                }
                let (guard, wait_res) = LIFECYCLE_STATE_CONDVAR
                    .wait_timeout(st, remaining)
                    .unwrap_or_else(|p| p.into_inner());
                st = guard;
                #[cfg(test)]
                {
                    st = maybe_pause_after_drain_wake(st);
                }
                if matches!(*st, LifecycleState::Draining { .. }) && wait_res.timed_out() {
                    return 0;
                }
            }
            LifecycleState::Initializing { .. } | LifecycleState::Serving { .. } => return 0,
        }
    }
}

/// Waits up to `timeout_ms` for an active teardown to reach `Stopped (0)`.
/// Returns `1` when Stopped, `0` on timeout (still Draining or active), `-1` on panic.
/// A finalizer logs its last line before it publishes `Stopped`, so its lines
/// have reached the host when this returns `1`.
#[no_mangle]
pub extern "C" fn dns_wait_until_stopped(timeout_ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| wait_until_stopped_inner(timeout_ms))).unwrap_or_else(|_| {
        log::error!("dns_wait_until_stopped: panic");
        -1
    })
}

pub(crate) fn current_session_generation_in_process() -> u64 {
    ACTIVE_SESSION_GENERATION.load(Ordering::Acquire)
}

/// Returns the active session generation (`> 0` while `Serving`, `0` when
/// Stopped/Initializing/Draining or on panic).
#[no_mangle]
pub extern "C" fn dns_current_session_generation() -> u64 {
    catch_unwind(AssertUnwindSafe(current_session_generation_in_process)).unwrap_or_else(|_| {
        log::error!("dns_current_session_generation: panic");
        0
    })
}

/// Returns the loopback UDP/TCP port bound by the live session (`0` when
/// stopped/draining or on panic).
#[no_mangle]
pub extern "C" fn dns_bound_port() -> u16 {
    catch_unwind(AssertUnwindSafe(|| BOUND_PORT.load(Ordering::Acquire))).unwrap_or_else(|_| {
        log::error!("dns_bound_port: panic");
        0
    })
}

/// Clears the cache of the state the caller captured. Takes the state rather
/// than re-reading the global slot: a caller that started before a restart must
/// clear the cache it was admitted against, never the one the new session
/// published.
fn clear_live_cache_sync(state: &ModuleState, reason: &str) {
    log_shutdown_line(clear_live_cache(state, reason));
}

/// `clear_live_cache_sync` without the log call, for callers that hold
/// `LIFECYCLE_LOCK` and report the line once it drops.
fn clear_live_cache(state: &ModuleState, reason: &str) -> ShutdownLine {
    let cache = state.cache.clone();
    match process_block_on(async move {
        cache.clear().await;
    }) {
        Ok(()) => (
            log::Level::Info,
            format!("resolver cache cleared ({reason})"),
        ),
        Err(e) => (
            log::Level::Warn,
            format!("resolver cache clear failed ({reason}): {e}"),
        ),
    }
}

/// Deletes the on-disk dump on behalf of `generation`.
///
/// The session check runs under the publication lock, so an operation admitted
/// before a restart cannot delete the dump the new session owns. The epoch bump
/// that stops in-flight writers happens only when the removal goes ahead.
fn remove_cache_dump_for_session(generation: u64, reason: &str) {
    let line = {
        let _dump = cache_dump_lock();
        if session_is_current(generation) {
            delete_cache_dump_locked(reason)
        } else {
            Some((
                log::Level::Info,
                format!(
                    "resolver cache dump kept ({reason}): the session that requested the removal has restarted"
                ),
            ))
        }
    };
    if let Some(line) = line {
        log_shutdown_line(line);
    }
}

/// Deletes the on-disk dump with no session check. The caller holds
/// `LIFECYCLE_LOCK` and captured `Serving` or `Stopped` in that same hold, so
/// no session newer than the one it captured can own the dump.
fn delete_cache_dump(reason: &str) -> Option<ShutdownLine> {
    let _dump = cache_dump_lock();
    delete_cache_dump_locked(reason)
}

/// Bumps the snapshot epoch, so no writer in flight publishes over the
/// removal, and deletes the dump. The caller holds `CACHE_DUMP_LOCK`.
fn delete_cache_dump_locked(reason: &str) -> Option<ShutdownLine> {
    CACHE_SNAPSHOT_EPOCH.fetch_add(1, Ordering::AcqRel);
    let path = current_cache_path()?;
    crate::cache_persist::remove_dump(path.as_ref());
    Some((
        log::Level::Info,
        format!("resolver cache dump removed ({reason})"),
    ))
}

pub(crate) fn is_ready_in_process() -> bool {
    let serving = matches!(
        *LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner()),
        LifecycleState::Serving { .. }
    );
    serving && runtime::is_running() && get_state().is_some()
}

#[no_mangle]
pub extern "C" fn dns_is_ready() -> c_int {
    catch_unwind(AssertUnwindSafe(|| i32::from(is_ready_in_process()))).unwrap_or_else(|_| {
        log::error!("dns_is_ready: panic");
        0
    })
}

/// Copies the process-wide resolver counters into `out`.
///
/// Read-only and allocation-free: the caller owns the destination struct, so
/// there is no matching `dns_*_free_*`. The counters are process statics, not
/// session state, so this answers whether or not `dns_init` has run. A stopped
/// resolver reports the totals accumulated by the previous session.
///
/// Returns 1 on success, 0 on a NULL pointer or panic.
///
/// # Safety
/// `out` must point to a writable `stats::StatsSnapshot` for the call duration.
#[no_mangle]
pub unsafe extern "C" fn dns_stats_snapshot(out: *mut stats::StatsSnapshot) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if out.is_null() {
            log::warn!("dns_stats_snapshot: null out pointer");
            return 0;
        }
        // SAFETY: caller contract guarantees `out` is writable and correctly
        // sized. `StatsSnapshot` is `Copy`, so nothing is dropped in place.
        unsafe { std::ptr::write(out, stats::snapshot()) };
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_stats_snapshot: panic");
        0
    })
}

pub(crate) fn dns_set_proxy_bypass_requested_in_process(requested: bool) {
    set_proxy_bypass_requested(requested);
}

#[no_mangle]
pub extern "C" fn dns_set_proxy_bypass_requested(enabled: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        set_proxy_bypass_requested(enabled != 0);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_set_proxy_bypass_requested: panic");
        0
    })
}

/// Installs the control-plane HMAC session. `session_len` must be 16 and
/// `key_len` must be 32. Returns 1 on success, 0 on any failure/panic.
///
/// # Safety
/// `session_ptr`/`key_ptr` must reference at least the stated lengths for the
/// call duration, or be null (rejected as failure).
#[no_mangle]
pub unsafe extern "C" fn dns_configure_proxy_control(
    session_ptr: *const u8,
    session_len: usize,
    key_ptr: *const u8,
    key_len: usize,
) -> c_int {
    catch_ffi_panic("dns_configure_proxy_control", || {
        if session_ptr.is_null() || key_ptr.is_null() || session_len != 16 || key_len != 32 {
            return 0;
        }
        let mut id = [0u8; 16];
        // Zeroizing so the staged key does not survive this frame. `configure`
        // scrubs the copy it receives once the session owns the material.
        let mut key = zeroize::Zeroizing::new([0u8; 32]);
        // SAFETY: pointers are non-null and lengths were validated above.
        unsafe {
            std::ptr::copy_nonoverlapping(session_ptr, id.as_mut_ptr(), 16);
            std::ptr::copy_nonoverlapping(key_ptr, key.as_mut_ptr(), 32);
        }
        proxy_control::configure(id, *key);
        1
    })
}

/// Clears any installed control-plane session. Returns 1 on success.
#[no_mangle]
pub extern "C" fn dns_clear_proxy_control() -> c_int {
    catch_ffi_panic("dns_clear_proxy_control", || {
        proxy_control::clear();
        1
    })
}

/// Returns true when the delta between `prev` and `next` changes anything the
/// live upstreams were built with. Today that is only the DNSSEC toggle: it sets
/// the upstream's default CD bit, frozen into the slot's `InnerState` when the
/// connection is built, so the upstreams must be rebuilt for a toggle to take
/// effect. DO is unconditional and plays no part. The App-side transaction also
/// bounces the whole backend for this knob (`saveFullConfigWithBounce`), which
/// rebuilds the pool from scratch.
///
/// Keep this function exhaustive and in sync with
/// `InnerState::built_for_dnssec`: the selection gate refuses to route any slot
/// whose snapshot disagrees with the configured policy, so a knob added here
/// without a matching field there would gate slots out with no rebuild able to
/// clear them.
pub(crate) fn needs_provider_rebuild(
    prev: &crate::config::ResolverOptions,
    next: &crate::config::ResolverOptions,
) -> bool {
    prev.dnssec != next.dnssec
}

/// Returns true when the delta changes client-visible cache policy. The DNSSEC
/// toggle flips the upstream CD bit, so answers cached under the other mode must
/// go, because those cached with CD set were never validated. The DO bit is
/// unconditional and plays no part. Log and serve-expired toggles do not
/// invalidate existing entries.
pub(crate) fn needs_cache_flush(
    prev: &crate::config::ResolverOptions,
    next: &crate::config::ResolverOptions,
) -> bool {
    prev.dnssec != next.dnssec
}

fn apply_resolver_options_checked(next: crate::config::ResolverOptions) -> bool {
    let _lifecycle = lifecycle_lock();
    let prev = crate::config::current();
    // The lifecycle lock is held for the whole call, so the generation read here
    // stays valid for the cache invalidation below.
    let session_generation = SESSION_GENERATION.load(Ordering::Acquire);
    let state = get_state();
    if let Some(ref state) = state {
        let current_ids = state.pool.provider_ids_canonical_order();
        let next_ids = crate::config::canonicalize_provider_ids(&next.doh_providers);
        if current_ids != next_ids {
            log::error!("resolver options rejected: provider list cannot change live");
            return false;
        }
    }

    crate::config::set(next);
    let new_opts = crate::config::current();
    if needs_provider_rebuild(&prev, &new_opts) {
        if let Some(ref state) = state {
            let gated_out = state
                .pool
                .rebuild_all_conns(&format!("dnssec toggled to {}", new_opts.dnssec));
            if gated_out > 0 {
                // Fail-closed: those slots hold a CD bit for the previous
                // setting, so routing skips them until a rebuild succeeds. The
                // maintenance tick retries them. Still return `true`:
                // `crate::config::set` already ran, and reporting a rejected
                // transaction would desync the Swift side from a change that
                // did take effect.
                log::error!(
                    "dnssec toggled to {}: {} provider conn(s) failed to rebuild and are gated out of routing until a later maintenance tick",
                    new_opts.dnssec,
                    gated_out
                );
            }
        }
    }
    if needs_cache_flush(&prev, &new_opts) {
        if let Some(ref state) = state {
            clear_live_cache_sync(state, "dnssec toggled");
        }
        remove_cache_dump_for_session(session_generation, "dnssec toggled");
    }
    true
}

fn parse_agent_resolver_options(
    opts: &macdns_agent::traits::ResolverOptions,
) -> Option<crate::config::ResolverOptions> {
    let parsed_ids: Option<Vec<_>> = opts
        .doh_providers
        .iter()
        .map(|raw| crate::config::DoHProviderId::parse_raw(raw.trim()))
        .collect();
    let parsed_ids = parsed_ids?;
    if parsed_ids.is_empty() {
        return None;
    }
    let provider_ids = crate::config::canonicalize_provider_ids(&parsed_ids);
    let dispatch_mode = match opts.doh_dispatch_mode.as_str() {
        "parallel" => crate::config::DispatchMode::Parallel,
        "staggeredParallel" => crate::config::DispatchMode::StaggeredParallel,
        "sequentialTimeout" => crate::config::DispatchMode::SequentialTimeout,
        _ => return None,
    };
    Some(crate::config::ResolverOptions {
        dnssec: opts.dnssec,
        log_queries: opts.log_queries,
        log_replies: opts.log_replies,
        prefetch: opts.prefetch,
        serve_expired: opts.serve_expired,
        doh_providers: provider_ids,
        dispatch_mode,
        answer_refinement: opts.dns_answer_refinement_enabled,
    })
}

pub(crate) fn dns_can_apply_resolver_options_in_process(
    opts: &macdns_agent::traits::ResolverOptions,
) -> bool {
    parse_agent_resolver_options(opts).is_some()
}

pub(crate) fn dns_set_resolver_options_in_process(
    opts: &macdns_agent::traits::ResolverOptions,
) -> bool {
    let Some(parsed) = parse_agent_resolver_options(opts) else {
        log::error!("resolver options rejected: invalid provider list or dispatch mode");
        return false;
    };
    apply_resolver_options_checked(parsed)
}

/// Sets resolver options sourced from UI-owned `state.json` toggles. Must be
/// called before `dns_init` for the initial values to influence `ProviderPool`
/// construction. Runtime calls update the global store. DNSSEC changes also
/// rebuild providers and flush the cache.
///
/// Returns 0 for invalid provider strings, invalid dispatch mode, null/invalid
/// UTF-8 pointers, or live provider-list changes.
///
/// # Safety
/// `provider_ids` must be null or a valid, NUL-terminated UTF-8 C string for
/// the call duration. Null is rejected before dereference.
#[no_mangle]
pub unsafe extern "C" fn dns_set_resolver_options(
    dnssec: c_int,
    _case_randomization: c_int,
    log_queries: c_int,
    log_replies: c_int,
    prefetch: c_int,
    serve_expired: c_int,
    _log_servfail: c_int,
    provider_ids: *const c_char,
    dispatch_mode: c_int,
    answer_refinement: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(raw_provider_ids) = (unsafe { cstr_to_string(provider_ids) }) else {
            log::error!("resolver options rejected: provider list pointer invalid");
            return 0;
        };
        let parsed_ids: Option<Vec<_>> = raw_provider_ids
            .split(',')
            .map(str::trim)
            .map(crate::config::DoHProviderId::parse_raw)
            .collect();
        let Some(parsed_ids) = parsed_ids else {
            log::error!("resolver options rejected: unknown provider id");
            return 0;
        };
        if parsed_ids.is_empty() {
            log::error!("resolver options rejected: empty provider list");
            return 0;
        }
        let provider_ids = crate::config::canonicalize_provider_ids(&parsed_ids);
        let Some(dispatch_mode) = crate::config::DispatchMode::from_ffi(dispatch_mode) else {
            log::error!(
                "resolver options rejected: invalid dispatch mode {}",
                dispatch_mode
            );
            return 0;
        };

        let opts = crate::config::ResolverOptions {
            dnssec: dnssec != 0,
            log_queries: log_queries != 0,
            log_replies: log_replies != 0,
            prefetch: prefetch != 0,
            serve_expired: serve_expired != 0,
            doh_providers: provider_ids,
            dispatch_mode,
            answer_refinement: answer_refinement != 0,
        };

        if apply_resolver_options_checked(opts) {
            1
        } else {
            0
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_set_resolver_options: panic");
        0
    })
}

/// The body of the `_from_state` exports, which catch its panics: one C
/// entrypoint per scheduler call, same arguments and codes.
///
/// # Safety
/// `state_path` and `blocklists_dir` must be NULL or valid NUL-terminated C
/// strings for the call duration.
unsafe fn blocklist_from_state(
    name: &'static str,
    state_path: *const c_char,
    blocklists_dir: *const c_char,
    expected_session: u64,
    call: fn(
        &std::path::Path,
        &std::path::Path,
        u64,
    ) -> blocklist_scheduler::SessionBlocklistResult,
) -> c_int {
    // SAFETY: forwarded caller contract.
    let Some(state) = (unsafe { cstr_to_string(state_path) }) else {
        log::error!("{name}: state_path is NULL or not UTF-8");
        return 0;
    };
    // SAFETY: forwarded caller contract.
    let Some(dir) = (unsafe { cstr_to_string(blocklists_dir) }) else {
        log::error!("{name}: blocklists_dir is NULL or not UTF-8");
        return 0;
    };
    match call(
        std::path::Path::new(&state),
        std::path::Path::new(&dir),
        expected_session,
    ) {
        blocklist_scheduler::SessionBlocklistResult::Ok => 1,
        blocklist_scheduler::SessionBlocklistResult::SessionRetired => 3,
        blocklist_scheduler::SessionBlocklistResult::Error(e) => {
            log::error!("{name}: {e}");
            0
        }
    }
}

/// Reads the `blocklist` fragment of `state_path`, applies its category
/// selection under `blocklists_dir` to the live `MultiCategoryDb`, and stores
/// the paths in the scheduler slot without spawning the refresh loop.
///
/// Lock order: `state.json.lock` (reentrant, so a caller holding it keeps one
/// hold) -> `commit_guard` -> `BLOCKLIST_PUBLISH_LOCK` -> `LIVE_GENERATION`.
/// The read, the translation, the `.current` resolution and the publication
/// all happen inside. `expected_session == 0` is admitted only while
/// `Stopped` (`3` while `Draining` or `Serving`). `expected_session > 0`
/// requires `Serving` with that live generation. A `state.json` this build
/// cannot use configures the default profile in memory and writes nothing.
///
/// Returns `1` on success, `0` on error, `3` on `sessionRetired`, `-1` on panic.
///
/// # Safety
/// `state_path` and `blocklists_dir` must be NULL or valid NUL-terminated C
/// strings for the call duration.
#[no_mangle]
pub unsafe extern "C" fn dns_configure_blocklist_from_state(
    state_path: *const c_char,
    blocklists_dir: *const c_char,
    expected_session: u64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: forwarded caller contract.
        unsafe {
            blocklist_from_state(
                "dns_configure_blocklist_from_state",
                state_path,
                blocklists_dir,
                expected_session,
                blocklist_scheduler::configure_from_state,
            )
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_configure_blocklist_from_state: panic");
        -1
    })
}

/// Rebuilds the live `MultiCategoryDb` from the `blocklist` fragment of
/// `state_path`, with the locks, admission and fallback of
/// `dns_configure_blocklist_from_state`.
///
/// Returns `1` on success, `0` on error, `3` on `sessionRetired`, `-1` on panic.
///
/// # Safety
/// `state_path` and `blocklists_dir` must be NULL or valid NUL-terminated C
/// strings for the call duration.
#[no_mangle]
pub unsafe extern "C" fn dns_reload_blocklist_from_state(
    state_path: *const c_char,
    blocklists_dir: *const c_char,
    expected_session: u64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: forwarded caller contract.
        unsafe {
            blocklist_from_state(
                "dns_reload_blocklist_from_state",
                state_path,
                blocklists_dir,
                expected_session,
                blocklist_scheduler::reload_from_state,
            )
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_reload_blocklist_from_state: panic");
        -1
    })
}

/// Stamps `last_updated = timestamp_cf_absolute_time` on the `blocklist`
/// fragment of `state_path` as a refresh of the live generation completing
/// now (`stamp_last_updated_if_current`). Returns `1` when the fragment holds
/// the stamp, `0` when no generation is live, it retired, a later completion
/// was stamped or `state.json` refused it, `-1` on a lock or write failure,
/// an invalid path or a panic.
///
/// # Safety
/// `state_path` must be NULL or a valid NUL-terminated C string for the call
/// duration.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn dns_test_blocklist_stamp_refresh_for_active_session(
    state_path: *const c_char,
    timestamp_cf_absolute_time: f64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: forwarded caller contract.
        let Some(state) = (unsafe { cstr_to_string(state_path) }) else {
            log::error!("dns_test_blocklist_stamp_refresh_for_active_session: invalid state_path");
            return -1;
        };
        use blocklist_scheduler::StampResult;
        match blocklist_scheduler::stamp_refresh_for_active_session(
            std::path::Path::new(&state),
            timestamp_cf_absolute_time,
        ) {
            Some(StampResult::Written | StampResult::Unchanged) => 1,
            None
            | Some(
                StampResult::StaleGeneration | StampResult::Superseded | StampResult::Refused(_),
            ) => 0,
            Some(StampResult::Failed(reason)) => {
                log::error!("dns_test_blocklist_stamp_refresh_for_active_session: {reason}");
                -1
            }
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_blocklist_stamp_refresh_for_active_session: panic");
        -1
    })
}

/// Spawns the blocklist refresh task on the active session runtime for
/// `expected_session`. Returns `1` on success, `0` on session mismatch /
/// stopped / unconfigured, `-1` on panic.
#[no_mangle]
pub extern "C" fn dns_start_blocklist_scheduler_for_session(expected_session: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if blocklist_scheduler::start_for_session(expected_session).is_ok() {
            1
        } else {
            0
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_start_blocklist_scheduler_for_session: panic");
        -1
    })
}

/// Runs an immediate blocklist refresh for `expected_session` and blocks the
/// caller until it finishes or the session shuts down.
/// Returns `1` changed, `0` unchanged, `2` loadedStale, `3` sessionRetired,
/// `-1` failed/stopped/panic.
#[no_mangle]
pub extern "C" fn dns_force_blocklist_update_for_session(expected_session: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(
        || match blocklist_scheduler::force_update_for_session(expected_session) {
            Ok(blocklist_scheduler::ForcedRefresh::Refreshed { changed: true }) => 1,
            Ok(blocklist_scheduler::ForcedRefresh::Refreshed { changed: false }) => 0,
            Ok(blocklist_scheduler::ForcedRefresh::LoadedStale) => 2,
            Ok(blocklist_scheduler::ForcedRefresh::SessionRetired) => 3,
            Err(e) => {
                log::error!("blocklist scheduler force_update: {}", e);
                -1
            }
        },
    ))
    .unwrap_or_else(|_| {
        log::error!("dns_force_blocklist_update_for_session: panic");
        -1
    })
}

/// # Safety
/// `path` must be a valid, NUL-terminated UTF-8 C string for the call
/// duration. Stashes the allowlist LMDB path so later list/add/remove FFI
/// calls can open it lazily. Does NOT open the env, because the resolver may
/// still be stopped when the UI reads or writes the allowlist.
#[no_mangle]
pub unsafe extern "C" fn dns_allowlist_set_path(path: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if path.is_null() {
            return -1;
        }
        let s = match unsafe { CStr::from_ptr(path) }.to_str() {
            Ok(v) => v,
            Err(e) => {
                log::error!("dns_allowlist_set_path: invalid path: {}", e);
                return -1;
            }
        };
        blocklist::set_allowlist_path(std::path::Path::new(s));
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_allowlist_set_path: panic");
        -1
    })
}

/// Returns a heap-allocated NUL-terminated JSON array of allowlisted
/// domains (`["a.com","b.com"]`). The caller owns the pointer and must
/// release it through `dns_allowlist_free_json`. Returns NULL on any error,
/// which the caller treats as an empty list.
#[no_mangle]
pub extern "C" fn dns_allowlist_list() -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let db = match blocklist::get_or_open_allowlist() {
            Ok(Some(db)) => db,
            Ok(None) => {
                log::warn!("dns_allowlist_list: path not configured");
                return None;
            }
            Err(e) => {
                log::error!("dns_allowlist_list: {}", e);
                return None;
            }
        };
        let domains = match db.list_domains() {
            Ok(v) => v,
            Err(e) => {
                log::error!("dns_allowlist_list: {}", e);
                return None;
            }
        };
        let json = match serde_json::to_string(&domains) {
            Ok(s) => s,
            Err(e) => {
                log::error!("dns_allowlist_list: json {}", e);
                return None;
            }
        };
        CString::new(json).ok()
    }));
    match result {
        Ok(Some(cs)) => cs.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_allowlist_list: panic");
            std::ptr::null_mut()
        }
    }
}

/// Copies `message` into a caller-owned buffer as a NUL-terminated C string,
/// truncated on a character boundary when it does not fit.
///
/// # Safety
/// `buf` must be either NULL or point to `len` writable bytes.
unsafe fn write_caller_buffer(buf: *mut c_char, len: usize, message: &str) {
    if buf.is_null() || len == 0 {
        return;
    }
    let mut end = message.len().min(len - 1);
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    // SAFETY: caller contract guarantees `len` writable bytes and `end < len`.
    unsafe {
        std::ptr::copy_nonoverlapping(message.as_ptr(), buf.cast::<u8>(), end);
        *buf.add(end) = 0;
    }
}

pub(crate) fn dns_apply_policy_snapshot_in_process(snapshot: &[u8]) -> Result<(), String> {
    let live = capture_live_session_for_mutation();
    #[cfg(test)]
    trigger_pause_hook(&TEST_POLICY_BEFORE_DECODE_HOOK);

    let raw = std::str::from_utf8(snapshot).map_err(|_| "invalid input".to_owned())?;
    let dto: crate::policy::PolicySnapshotDto =
        serde_json::from_str(raw).map_err(|e| format!("invalid json: {e}"))?;
    let scope_for_build = live.as_ref().map(|(_, _, scope)| Arc::clone(scope));
    // The build error already identifies the offending entry, and it leads
    // the message so a truncated buffer still names it.
    let candidate = crate::policy::build_snapshot_with_scope(&dto, scope_for_build)?;
    let Some((captured_gen, captured_state, captured_scope)) = live else {
        return Err("resolver not initialized".to_owned());
    };
    #[cfg(test)]
    trigger_pause_hook(&TEST_POLICY_BEFORE_PUBLISH_HOOK);
    let _lifecycle = lifecycle_lock();
    if !is_serving_session(captured_gen)
        || !captured_scope.is_accepting()
        || !get_state().is_some_and(|cur| Arc::ptr_eq(&cur, &captured_state))
    {
        return Err("resolver session retired".to_owned());
    }
    captured_state.policy.store(std::sync::Arc::new(candidate));
    Ok(())
}

/// # Safety
/// `json` must satisfy the `dns_apply_policy_snapshot` contract. `error_buf`
/// must be either NULL or point to `error_len` writable bytes. On rejection it
/// receives a NUL-terminated message naming the offending entry, truncated to
/// fit. Nothing is allocated on the Rust side for the caller, so there is no
/// matching free function.
///
/// Same atomic whole-snapshot semantics as `dns_apply_policy_snapshot`: the
/// candidate policy is built and validated before anything live changes, and a
/// rejected entry leaves the previous policy fully active. Returns 1 on
/// success, 0 on invalid input, build failure, missing runtime state, or panic.
#[no_mangle]
pub unsafe extern "C" fn dns_apply_policy_snapshot(
    json: *const c_char,
    error_buf: *mut c_char,
    error_len: usize,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // The message reaches the host through `error_buf`, which logs it
        // with the consequence.
        let report = |message: String| {
            // SAFETY: caller contract guarantees `error_len` writable bytes.
            unsafe { write_caller_buffer(error_buf, error_len, &message) };
            0
        };

        let Some(raw) = (unsafe { cstr_to_string(json) }) else {
            return report("invalid input".into());
        };
        match dns_apply_policy_snapshot_in_process(raw.as_bytes()) {
            Ok(()) => 1,
            Err(message) => report(message),
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_apply_policy_snapshot: panic");
        0
    })
}

/// # Safety
/// `json` must be a valid, NUL-terminated UTF-8 C string holding a JSON array
/// of `{"domain":..,"forwardIP":..}` records for the call duration.
///
pub(crate) fn dns_apply_ephemeral_routes_in_process(
    records: &[crate::policy::EphemeralRouteRecord],
) -> bool {
    let Some((captured_gen, captured_state, captured_scope)) = capture_live_session_for_mutation()
    else {
        log::error!("dns_apply_ephemeral_routes: resolver not initialized");
        return false;
    };
    let candidate = crate::policy::build_ephemeral_routes_with_scope(
        records,
        Some(Arc::clone(&captured_scope)),
    );
    let _lifecycle = lifecycle_lock();
    if !is_serving_session(captured_gen)
        || !captured_scope.is_accepting()
        || !get_state().is_some_and(|cur| Arc::ptr_eq(&cur, &captured_state))
    {
        log::warn!(
            "dns_apply_ephemeral_routes: discarding candidate built for retired session {}",
            captured_gen
        );
        return false;
    }
    captured_state
        .ephemeral_zones
        .store(std::sync::Arc::new(std::sync::Arc::new(candidate)));
    true
}

/// Replaces the routes discovered from the attached network's DHCP search
/// domains as one table. An empty array clears them. These routes are
/// runtime-derived and never persisted to `state.json`. Records outside the
/// private-use suffixes are dropped by the resolver, so a hostile search-domain
/// list cannot capture a public namespace. Returns 1 on success, 0 on invalid
/// input, missing runtime state, or panic.
///
/// # Safety
/// `json` must be NULL or a valid, NUL-terminated UTF-8 C string for the call
/// duration.
#[no_mangle]
pub unsafe extern "C" fn dns_apply_ephemeral_routes(json: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some((captured_gen, captured_state, captured_scope)) =
            capture_live_session_for_mutation()
        else {
            log::error!("dns_apply_ephemeral_routes: resolver not initialized");
            return 0;
        };
        #[cfg(test)]
        trigger_pause_hook(&TEST_EPHEMERAL_BEFORE_DECODE_HOOK);
        let Some(raw) = (unsafe { cstr_to_string(json) }) else {
            log::error!("dns_apply_ephemeral_routes: invalid input");
            return 0;
        };
        let records: Vec<crate::policy::EphemeralRouteRecord> = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(e) => {
                log::error!("dns_apply_ephemeral_routes: invalid json: {}", e);
                return 0;
            }
        };
        let candidate = crate::policy::build_ephemeral_routes_with_scope(
            &records,
            Some(Arc::clone(&captured_scope)),
        );
        #[cfg(test)]
        trigger_pause_hook(&TEST_EPHEMERAL_BEFORE_PUBLISH_HOOK);
        let _lifecycle = lifecycle_lock();
        if !is_serving_session(captured_gen)
            || !captured_scope.is_accepting()
            || !get_state().is_some_and(|cur| Arc::ptr_eq(&cur, &captured_state))
        {
            log::warn!(
                "dns_apply_ephemeral_routes: discarding candidate built for retired session {}",
                captured_gen
            );
            return 0;
        }
        captured_state
            .ephemeral_zones
            .store(std::sync::Arc::new(std::sync::Arc::new(candidate)));
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_apply_ephemeral_routes: panic");
        0
    })
}

pub(crate) fn dns_apply_network_snapshot_in_process(raw: Option<&str>) -> bool {
    let Some((captured_gen, captured_state, captured_scope)) = capture_live_session_for_mutation()
    else {
        log::error!("dns_apply_network_snapshot: resolver not initialized");
        return false;
    };
    // A refused snapshot still means the host moved on, so the previous
    // network's prefix must not survive it.
    let parsed = match raw {
        Some(raw) => crate::network_profile::NetworkSnapshot::from_json(raw),
        None => Err("invalid input".to_string()),
    };
    let snapshot = match parsed {
        Ok(snapshot) => snapshot,
        Err(e) => {
            let _lifecycle = lifecycle_lock();
            if is_serving_session(captured_gen)
                && captured_scope.is_accepting()
                && get_state().is_some_and(|cur| Arc::ptr_eq(&cur, &captured_state))
            {
                captured_state.network.invalidate();
            }
            log::error!(
                "dns_apply_network_snapshot: {}; NAT64 synthesis off until the next valid snapshot",
                e
            );
            return false;
        }
    };
    let _lifecycle = lifecycle_lock();
    if !is_serving_session(captured_gen)
        || !captured_scope.is_accepting()
        || !get_state().is_some_and(|cur| Arc::ptr_eq(&cur, &captured_state))
    {
        log::warn!(
            "dns_apply_network_snapshot: discarding snapshot for retired session {}",
            captured_gen
        );
        return false;
    }
    match crate::network_profile::apply_snapshot_on_scope(
        &captured_state.network,
        snapshot,
        &captured_scope,
    ) {
        Ok(()) => true,
        Err(e) => {
            log::error!("dns_apply_network_snapshot: discovery not started: {}", e);
            false
        }
    }
}

/// # Safety
/// `json` must be a valid, NUL-terminated UTF-8 C string valid for the call
/// duration, holding the attached network's facts:
/// `{"ipv4":bool,"ipv6":bool,"interface":"en0","interfaceIndex":11,
/// "resolvers":["172.20.10.1","fe80::1"]}`. `resolvers` are the primary
/// service's own DNS servers, never a VPN or system-wide override.
///
/// Starts a new network generation: NAT64 synthesis stops at once and resumes
/// only after RFC 7050 discovery against these resolvers finds a prefix. The
/// host calls this on service start, on every network configuration change,
/// and on wake. A rejected snapshot still ends the current generation, so the
/// previous network's prefix never outlives it. Returns 1 on success, 0 on
/// invalid input, missing runtime state, or panic.
#[no_mangle]
pub unsafe extern "C" fn dns_apply_network_snapshot(json: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let raw = unsafe { cstr_to_string(json) };
        c_int::from(dns_apply_network_snapshot_in_process(raw.as_deref()))
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_apply_network_snapshot: panic");
        0
    })
}

/// # Safety
/// `domains_json` must be a valid, NUL-terminated UTF-8 C string holding a
/// JSON array of domain strings, valid for the call duration. Every domain is
/// validated before any write begins, and the replacement commits in a single
/// LMDB transaction, so the allowlist is never partially applied. Returns 1
/// on success, -1 on any error (path not set, invalid JSON, invalid domain,
/// LMDB failure, panic).
#[no_mangle]
pub unsafe extern "C" fn dns_allowlist_replace_json(domains_json: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if domains_json.is_null() {
            return -1;
        }
        let s = match unsafe { CStr::from_ptr(domains_json) }.to_str() {
            Ok(v) => v,
            Err(e) => {
                log::error!("dns_allowlist_replace_json: {}", e);
                return -1;
            }
        };
        let raw: Vec<String> = match serde_json::from_str(s) {
            Ok(v) => v,
            Err(e) => {
                log::error!("dns_allowlist_replace_json: invalid json: {}", e);
                return -1;
            }
        };

        // Validate the complete set before opening a write transaction so a
        // malformed entry can never leave a partially replaced allowlist.
        let mut names = Vec::with_capacity(raw.len());
        for domain in &raw {
            match DomainName::new(domain) {
                Ok(n) => names.push(n),
                Err(e) => {
                    log::warn!(
                        "dns_allowlist_replace_json: invalid domain {:?}: {}",
                        domain,
                        e
                    );
                    return -1;
                }
            }
        }

        match blocklist::replace_allowlist_verified(&names) {
            Ok(()) => 1,
            Err(e) => {
                log::error!("dns_allowlist_replace_json: {}", e);
                -1
            }
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_allowlist_replace_json: panic");
        -1
    })
}

/// Makes the allowlist LMDB (the path set with `dns_allowlist_set_path`)
/// hold exactly the enabled `allowlist` entries of `state_path`, read under
/// `state.json.lock` (reentrant). A missing `state.json` empties it.
///
/// Returns `1` when LMDB holds that set, `0` when nothing was written (a
/// NULL or non-UTF-8 path, a `state.json` that is invalid, above 16 MiB,
/// unreadable or of another schema, malformed policy, a domain the resolver
/// cannot store, an LMDB or containment failure), `-1` on panic. The reason
/// is logged.
///
/// # Safety
/// `state_path` must be NULL or a valid NUL-terminated C string for the call
/// duration.
#[no_mangle]
pub unsafe extern "C" fn dns_config_sync_allowlist_from_state(state_path: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: forwarded caller contract.
        let Some(path) = (unsafe { cstr_to_string(state_path) }) else {
            log::error!("dns_config_sync_allowlist_from_state: state_path is NULL or not UTF-8");
            return 0;
        };
        match blocklist::sync_allowlist_from_state(std::path::Path::new(&path)) {
            blocklist::AllowlistSyncOutcome::Synced { .. } => 1,
            blocklist::AllowlistSyncOutcome::Refused(_) => 0,
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_config_sync_allowlist_from_state: panic");
        -1
    })
}

/// # Safety
/// `ptr` must be either NULL or a pointer previously returned by
/// `dns_allowlist_list`. Passing any other value is undefined behaviour.
/// Reclaims the CString heap buffer handed to the Swift side.
#[no_mangle]
pub unsafe extern "C" fn dns_allowlist_free_json(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller contract guarantees ptr came from `CString::into_raw`.
        let _ = unsafe { CString::from_raw(ptr) };
    }))
    .map_err(|_| log::error!("dns_allowlist_free_json: panic"));
}

// --- Blocked-query log sampler (F1A-02) ---

/// Registers the callback that receives sampled BLOCKED lines on the
/// resolver's telemetry thread, never on the query path. The resolver applies
/// the log budget (50 lines per monotonic 1 s window) and passes how many lines
/// it withheld before this one. NULL clears the callback. Stats and the lookup
/// history count every blocked lookup regardless. Returns `1` on success, `-1`
/// on panic.
#[no_mangle]
pub extern "C" fn dns_set_blocked_sampled_callback(
    cb: Option<blocklist::BlockedSampledCallback>,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        blocklist::set_blocked_sampled_callback(cb);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_set_blocked_sampled_callback: panic");
        -1
    })
}

// --- End blocked-query log sampler (F1A-02) ---

/// Routes Rust `log::{error,warn,info}!` lines into the hosting process.
/// Without this the dylib's stderr is discarded by launchd (no
/// `StandardErrorPath` in the LaunchAgent plist), making hickory and our own
/// warn/error output invisible and leaving SERVFAIL investigations blind.
/// It installs the logger and the panic hook too, so calls made before
/// `dns_init`, such as the lookup history set up at agent launch, log as well.
/// Returns 1 on success, 0 on panic. The host logs the failure so a silent
/// downgrade to stderr-only output does not go unnoticed.
///
/// The callback runs synchronously on resolver threads, including a stop bound
/// to a deadline, so it must return promptly and must not block or take locks
/// the resolver may wait on. The Agent's callback only writes to `os.Logger`.
#[no_mangle]
pub extern "C" fn dns_set_log_callback(cb: log_hooks::LogCallback) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        log_hooks::set_log_callback(cb);
        install_ffi_logger();
        log_hooks::install_panic_hook();
    }))
    .map(|_| 1)
    .unwrap_or_else(|_| {
        log::error!("dns_set_log_callback: panic");
        0
    })
}

struct FfiLogger;

impl log::Log for FfiLogger {
    /// Foreign Debug/Trace is too noisy for os.log. The transport tracing
    /// subscriber forwards only selected h2 lifecycle evidence at Info.
    fn enabled(&self, m: &log::Metadata) -> bool {
        if matches!(
            m.level(),
            log::Level::Error | log::Level::Warn | log::Level::Info
        ) {
            return true;
        }
        let t = m.target();
        t.starts_with("macdns_resolver") || t.starts_with("macdns")
    }

    fn log(&self, r: &log::Record) {
        if !self.enabled(r.metadata()) {
            return;
        }
        let msg = format!("{}", r.args());
        log_hooks::emit_log(r.level(), r.target(), &msg);
    }

    fn flush(&self) {}
}

static FFI_LOGGER: FfiLogger = FfiLogger;

fn install_ffi_logger() {
    // `set_logger` succeeds only once per process. Later `dns_init` calls are
    // no-ops.
    if log::set_logger(&FFI_LOGGER).is_ok() {
        log::set_max_level(log::LevelFilter::Debug);
    }
    provider_transport_trace::install();
}

/// Registers a callback invoked on every accepted query when
/// `log_queries` is enabled. The callback runs on the listener task
/// thread, so it must be cheap and non-blocking.
#[no_mangle]
pub extern "C" fn dns_set_query_callback(cb: log_hooks::QueryCallback) {
    let _ = catch_unwind(AssertUnwindSafe(|| log_hooks::set_query_callback(cb)))
        .map_err(|_| log::error!("dns_set_query_callback: panic"));
}

/// Registers a callback invoked on every outbound reply when
/// `log_replies` is enabled. Same latency contract as the query callback.
#[no_mangle]
pub extern "C" fn dns_set_reply_callback(cb: log_hooks::ReplyCallback) {
    let _ = catch_unwind(AssertUnwindSafe(|| log_hooks::set_reply_callback(cb)))
        .map_err(|_| log::error!("dns_set_reply_callback: panic"));
}

/// Registers a callback invoked on every SERVFAIL emitted by the proxy. The
/// host routes these to a dedicated os.log subsystem so operators can page on
/// real upstream outages without drowning in benign noise.
#[no_mangle]
pub extern "C" fn dns_set_servfail_callback(cb: log_hooks::ServfailCallback) {
    let _ = catch_unwind(AssertUnwindSafe(|| log_hooks::set_servfail_callback(cb)))
        .map_err(|_| log::error!("dns_set_servfail_callback: panic"));
}

/// Builds the record of one override. The offline value rules come first and
/// are `macdns_config::policy_semantic`'s, shared with the configuration
/// writers, so a value they admit fails here only where hickory's presentation
/// parser refuses it, as a generic type such as `CAA` can.
pub(crate) fn parse_override(qtype: &str, value: &str) -> Result<(RecordType, RData), String> {
    use macdns_config::policy_semantic::{
        override_value_rejection, parse_mx_preference, DEFAULT_MX_PREFERENCE,
    };

    if let Some(reason) = override_value_rejection(qtype, value) {
        return Err(reason);
    }
    match qtype {
        "A" => {
            let ip: IpAddr = value
                .parse()
                .map_err(|e: std::net::AddrParseError| e.to_string())?;
            if let IpAddr::V4(v4) = ip {
                Ok((RecordType::A, RData::A(A(v4))))
            } else {
                Err("not v4".into())
            }
        }
        "AAAA" => {
            let ip: IpAddr = value
                .parse()
                .map_err(|e: std::net::AddrParseError| e.to_string())?;
            if let IpAddr::V6(v6) = ip {
                Ok((RecordType::AAAA, RData::AAAA(AAAA(v6))))
            } else {
                Err("not v6".into())
            }
        }
        "CNAME" => {
            let name = hickory_proto::rr::Name::from_str(value).map_err(|e| e.to_string())?;
            Ok((RecordType::CNAME, RData::CNAME(CNAME(name))))
        }
        "PTR" => {
            let name = hickory_proto::rr::Name::from_str(value).map_err(|e| e.to_string())?;
            Ok((RecordType::PTR, RData::PTR(PTR(name))))
        }
        "NS" => {
            let name = hickory_proto::rr::Name::from_str(value).map_err(|e| e.to_string())?;
            Ok((RecordType::NS, RData::NS(NS(name))))
        }
        "MX" => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            let (pref, host) = match parts.as_slice() {
                [host] => (DEFAULT_MX_PREFERENCE, *host),
                [pref, host] => (
                    parse_mx_preference(pref)
                        .ok_or_else(|| format!("invalid MX preference {pref}"))?,
                    *host,
                ),
                _ => return Err("MX: [priority] hostname".into()),
            };
            let name = hickory_proto::rr::Name::from_str(host).map_err(|e| e.to_string())?;
            Ok((RecordType::MX, RData::MX(MX::new(pref, name))))
        }
        "TXT" => Ok((
            RecordType::TXT,
            RData::TXT(TXT::new(vec![value.to_string()])),
        )),
        "CAA" => {
            // Presentation format "<flags> <tag> <value>", with a tag such as
            // issue, issuewild or iodef. Parsed through hickory's zonefile path
            // because CAA is `#[non_exhaustive]` with no generic public ctor.
            let parts: Vec<&str> = value.splitn(3, ' ').collect();
            if parts.len() != 3 {
                return Err("CAA: flags tag value".into());
            }
            let _flags: u8 = parts[0]
                .parse()
                .map_err(|e: std::num::ParseIntError| e.to_string())?;
            let rdata = RData::try_from_str(RecordType::CAA, value).map_err(|e| e.to_string())?;
            Ok((RecordType::CAA, rdata))
        }
        other => {
            // Every other nameable type (HTTPS, SVCB, TLSA, SSHFP, NAPTR, DS,
            // DNSKEY, NSEC, NSEC3, RRSIG, HINFO and more) goes through hickory's
            // zonefile presentation parser instead of a hand-rolled format.
            let rtype = RecordType::from_str(other)
                .map_err(|e| format!("unsupported qtype {:?}: {}", other, e))?;
            let rdata = RData::try_from_str(rtype, value)
                .map_err(|e| format!("parse {} value {:?}: {}", other, value, e))?;
            Ok((rtype, rdata))
        }
    }
}

/// Publishes a forwarding transition. The value lands before the counter, which
/// rules out the one unsafe pairing: a new generation next to the previous
/// forward. The opposite skew stays reachable: a reader that samples the value
/// before this writer and the counter after it sees the new forward with the old
/// generation. That is safe because `PolicyGeneration` pins the forward `Arc`
/// itself and rejects on identity, not on the counter alone. Headroom is checked
/// before anything is published, so a forward the exhausted counter refuses is
/// never installed.
///
/// The load/store pair replaces a `fetch_update` because it must bracket the
/// value write. That is sound only because every mutation of
/// `forward_generation` happens under the lifecycle lock, which every caller
/// already holds.
fn publish_forward_transition(state: &ModuleState, forward: Option<Arc<ForwardResolver>>) -> bool {
    let Some(next_generation) = state
        .forward_generation
        .load(Ordering::Acquire)
        .checked_add(1)
    else {
        return false;
    };
    state.forward.store(Arc::new(forward));
    state
        .forward_generation
        .store(next_generation, Ordering::Release);
    true
}

fn publish_forward_rebuild_if_current(
    state: &ModuleState,
    expected_generation: u64,
    rebuilt: ForwardResolver,
) -> bool {
    let _lifecycle = lifecycle_lock();
    if state.forward_generation.load(Ordering::Acquire) != expected_generation {
        return false;
    }
    state.forward.store(Arc::new(Some(Arc::new(rebuilt))));
    true
}

fn is_session_warming_up(expected_generation: u64) -> bool {
    let window = {
        #[cfg(feature = "test-hooks")]
        {
            let override_ms = TEST_WARMUP_OVERRIDE_MS.load(Ordering::Acquire);
            if override_ms == u64::MAX {
                RESOLVER_WARMUP_WINDOW
            } else {
                Duration::from_millis(override_ms)
            }
        }
        #[cfg(not(feature = "test-hooks"))]
        {
            RESOLVER_WARMUP_WINDOW
        }
    };
    let st = LIFECYCLE_STATE.lock().unwrap_or_else(|p| p.into_inner());
    match *st {
        LifecycleState::Serving {
            generation,
            started_at,
        } if generation == expected_generation => started_at.elapsed() < window,
        _ => false,
    }
}

/// Runs one direct DoH health probe in-process against the live resolver
/// session without touching loopback listeners, the cache, or forwarding.
/// Returns `(still_running, warming_up, probe_ok)`.
pub(crate) fn probe_direct_doh_in_process() -> (bool, bool, bool) {
    let Some((gen_id, state, scope)) = capture_live_session_for_mutation() else {
        return (false, false, false);
    };
    let warming_up = is_session_warming_up(gen_id);
    let cancel = scope.cancel_token();
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if let Err(error) = scope.spawn(async move {
        let ok = crate::query::probe_recursive_resolution(state.as_ref(), cancel).await;
        let _ = tx.send(ok);
    }) {
        log::warn!("recursive resolution probe failed: {}", error);
        let still_running = capture_live_session_for_mutation().is_some();
        return (still_running, warming_up, false);
    }
    let ok = match rx.recv() {
        Ok(ok) => ok,
        Err(_) => {
            log::warn!("recursive resolution probe cancelled by session shutdown");
            false
        }
    };
    let still_running = capture_live_session_for_mutation().is_some();
    (still_running, warming_up, ok)
}

/// Probes the network's DHCP resolvers in-process against the live session
/// scope without changing live forwarding state. Returns `true` only when one
/// of `servers` answers a fresh query.
pub(crate) fn probe_network_dns_in_process(servers: &[String]) -> bool {
    if servers.is_empty() {
        return false;
    }
    let Some((_, _, scope)) = capture_live_session_for_mutation() else {
        return false;
    };
    let started = std::time::Instant::now();
    let probed = servers.to_vec();
    let scope_for_probe = Arc::clone(&scope);
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    if let Err(error) = scope.spawn(async move {
        let outcome = crate::forward::probe_network_dns_with_scope(&probed, scope_for_probe).await;
        let _ = tx.send(outcome);
    }) {
        log::warn!("network DNS probe failed: {}", error);
        return false;
    }
    match rx.recv() {
        Ok(Ok(())) => true,
        Ok(Err(failure)) => {
            log::warn!(
                "health-probe kind=network-dns servers={} failure={} duration_ms={}",
                servers.join(","),
                failure,
                started.elapsed().as_millis()
            );
            false
        }
        Err(_) => {
            log::warn!("network DNS probe cancelled by session shutdown");
            false
        }
    }
}

/// Defense-in-depth ceiling on the array size the forwarding FFI will
/// dereference. The Swift host sends a handful of resolvers, but a buggy or
/// hostile caller passing `i32::MAX` with a smaller array would otherwise tip
/// `slice::from_raw_parts` into UB.
const MAX_FORWARDING_SERVERS: usize = 64;

/// Reads the C server array shared by the forwarding entrypoints. Rejects
/// rather than truncates an out-of-range count: truncating would still read
/// `MAX_FORWARDING_SERVERS` entries from an array that may be far smaller.
///
/// # Safety
/// `servers` must point to a valid array of `count` null-terminated UTF-8 C strings.
unsafe fn read_forwarding_servers(
    entrypoint: &str,
    servers: *const *const c_char,
    count: c_int,
) -> Option<Vec<String>> {
    if count <= 0 {
        log::warn!("{entrypoint}: empty server list");
        return None;
    }
    if servers.is_null() {
        log::warn!("{entrypoint}: null servers pointer");
        return None;
    }
    let Ok(count) = usize::try_from(count) else {
        log::warn!("{entrypoint}: invalid server count");
        return None;
    };
    if count > MAX_FORWARDING_SERVERS {
        log::error!(
            "{entrypoint}: count {count} exceeds cap {MAX_FORWARDING_SERVERS}; rejecting (caller must trim array)"
        );
        return None;
    }
    let server_ptrs = unsafe { std::slice::from_raw_parts(servers, count) };
    let mut parsed = Vec::with_capacity(count);
    for &ptr in server_ptrs {
        if ptr.is_null() {
            continue;
        }
        if let Ok(server) = unsafe { CStr::from_ptr(ptr) }.to_str() {
            parsed.push(server.to_string());
        }
    }
    Some(parsed)
}

pub(crate) fn dns_enable_forwarding_in_process(servers: &[String]) -> bool {
    if servers.is_empty() {
        log::warn!("dns_enable_forwarding: empty server list");
        return false;
    }
    if servers.len() > MAX_FORWARDING_SERVERS {
        log::error!(
            "dns_enable_forwarding: count {} exceeds cap {MAX_FORWARDING_SERVERS}; rejecting (caller must trim array)",
            servers.len()
        );
        return false;
    }
    let Some((captured_gen, captured_state, captured_scope)) = capture_live_session_for_mutation()
    else {
        return false;
    };
    let resolver = match ForwardResolver::new_with_scope(servers, Arc::clone(&captured_scope)) {
        Ok(r) => r,
        Err(e) => {
            log::error!("forwarding: {}", e);
            return false;
        }
    };
    let _lifecycle = lifecycle_lock();
    if !is_serving_session(captured_gen)
        || !captured_scope.is_accepting()
        || !get_state().is_some_and(|cur| Arc::ptr_eq(&cur, &captured_state))
    {
        log::warn!(
            "dns_enable_forwarding: discarding forwarding resolver built for retired session {}",
            captured_gen
        );
        return false;
    }
    if !publish_forward_transition(captured_state.as_ref(), Some(Arc::new(resolver))) {
        log::error!("forwarding generation exhausted; enable rejected");
        return false;
    }
    log::debug!("forwarding enabled: {:?}", servers);
    true
}

/// # Safety
/// `servers` must point to a valid array of `count` null-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn dns_enable_forwarding(
    servers: *const *const c_char,
    count: c_int,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(v) = (unsafe { read_forwarding_servers("dns_enable_forwarding", servers, count) })
        else {
            return 0;
        };
        c_int::from(dns_enable_forwarding_in_process(&v))
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_enable_forwarding: panic");
        0
    })
}

pub(crate) fn dns_disable_forwarding_in_process() -> bool {
    // Read the serving generation before waiting for the lock, so a call
    // made during a restart cannot disable the next session's forwarding.
    let captured_gen = ACTIVE_SESSION_GENERATION.load(Ordering::Acquire);
    if captured_gen == 0 {
        return false;
    }
    let _lifecycle = lifecycle_lock();
    if !is_serving_session(captured_gen) {
        return false;
    }
    let Some(state) = get_state() else {
        return false;
    };
    if !publish_forward_transition(state.as_ref(), None) {
        log::error!("forwarding generation exhausted; disable rejected");
        return false;
    }
    log::debug!("forwarding disabled");
    true
}

#[no_mangle]
pub extern "C" fn dns_disable_forwarding() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        c_int::from(dns_disable_forwarding_in_process())
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_disable_forwarding: panic");
        0
    })
}

pub(crate) fn dns_flush_cache_in_process() {
    // Clear synchronously so callers see an empty cache when this returns.
    // An async clear would race the `dns_snapshot_cache` that
    // MaintenanceManager calls right after a flush, and the snapshot could
    // write mid-clear entries back to disk.
    //
    // Unlike `dns_notify_network_change`, the capture deliberately follows
    // whichever session is live once `LIFECYCLE_LOCK` frees. A flush is the
    // user's eviction request, and a session restarted while it waited
    // restored the very dump the flush must remove. The host gets no
    // return value, so a refused flush would be lost silently.
    let (lines, rebuild) = flush_cache_and_dump_under_lifecycle_lock();
    for line in lines {
        log_shutdown_line(line);
    }

    #[cfg(test)]
    trigger_pause_hook(&TEST_FLUSH_BEFORE_REBUILD_HOOK);

    if let Some((token, s, (active_gen, scope))) = rebuild {
        rebuild_upstreams_for_session(token, active_gen, &s, &scope, "cache flush");
    }
}

/// The user-facing flush. It resets everything one session holds: its cached
/// answers, the cache dump, and, while that session serves, its provider
/// connections, forward zone resolvers and forwarding resolver, the same
/// rebuild `dns_notify_network_change` does.
///
/// A flush made while a restart is in progress waits for `LIFECYCLE_LOCK` and
/// acts on the session that restart brings up. Every step runs on that one
/// captured session, so a restart in the middle never splits the flush across
/// two generations: the steps left after it are skipped.
#[no_mangle]
pub extern "C" fn dns_flush_cache() {
    let _ = catch_unwind(AssertUnwindSafe(dns_flush_cache_in_process))
        .map_err(|_| log::error!("dns_flush_cache: panic"));
}

pub(crate) fn dns_set_cache_path_in_process(path: Option<&std::path::Path>) {
    let _dump = cache_dump_lock();
    cache_path_slot().store(path.map(|p| Arc::new(p.to_path_buf())));
}

/// # Safety
/// `path` must be a valid, NUL-terminated UTF-8 C string for the call duration.
///
/// Configures the on-disk path for cache snapshots. Must be called BEFORE
/// `dns_init` for the initial restore to fire, and kept set through
/// `dns_shutdown` so the snapshot lands in the same location. Passing a
/// NULL pointer clears the path (disables persistence entirely).
#[no_mangle]
pub unsafe extern "C" fn dns_set_cache_path(path: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if path.is_null() {
            dns_set_cache_path_in_process(None);
            return;
        }
        let Ok(s) = unsafe { CStr::from_ptr(path) }.to_str() else {
            return;
        };
        dns_set_cache_path_in_process(Some(std::path::Path::new(s)));
    }))
    .map_err(|_| log::error!("dns_set_cache_path: panic"));
}

pub(crate) fn dns_set_history_path_in_process(path: &std::path::Path) {
    *HISTORY_PATH.lock().unwrap_or_else(|p| p.into_inner()) = Some(path.to_path_buf());
}

/// # Safety
/// `path` must be NULL or a valid, NUL-terminated C string for the call
/// duration.
///
/// Sets the location of the lookup history database. Called before
/// `dns_init`, like `dns_set_cache_path`. The store picks it up on the next
/// `dns_configure_history`. A NULL or non-UTF-8 path is rejected and logged,
/// and the previous path stays.
#[no_mangle]
pub unsafe extern "C" fn dns_set_history_path(path: *const c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        let Some(path) = (unsafe { cstr_to_string(path) }) else {
            log::error!("dns_set_history_path: path is NULL or not UTF-8");
            return;
        };
        dns_set_history_path_in_process(std::path::Path::new(&path));
    }))
    .map_err(|_| log::error!("dns_set_history_path: panic"));
}

pub(crate) fn dns_configure_history_in_process(
    enabled: bool,
    retention_days: u32,
    popular_count: u32,
    popular_days: u32,
) -> bool {
    let path = HISTORY_PATH
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone();
    match history::configure(path, enabled, retention_days, popular_count, popular_days) {
        Ok(()) => true,
        Err(e) => {
            log::error!("lookup history settings rejected: {}", e);
            false
        }
    }
}

/// Applies the lookup history settings live. `retention_days` is one of 7,
/// 14, 30 or 90, `popular_count` one of 0, 100, 250, 500, 1000 or 2000, and
/// `popular_days` one of 1, 7, 14 or 30, never longer than the retention.
/// Turning history off stops recording and keeps the database.
/// `dns_history_clear` is what deletes it.
///
/// Returns 1 as soon as the writer has the settings, without waiting for it.
/// Returns 0 when a value is outside its allowed set, when the writer is
/// gone, or on panic. Except after a panic, a 0 leaves the previous settings
/// in effect.
#[no_mangle]
pub extern "C" fn dns_configure_history(
    enabled: c_int,
    retention_days: c_int,
    popular_count: c_int,
    popular_days: c_int,
) -> c_int {
    catch_ffi_panic("dns_configure_history", || {
        let (Ok(retention_days), Ok(popular_count), Ok(popular_days)) = (
            u32::try_from(retention_days),
            u32::try_from(popular_count),
            u32::try_from(popular_days),
        ) else {
            log::error!(
                "lookup history settings rejected: negative value (retention {}, popular {} over {} days)",
                retention_days,
                popular_count,
                popular_days
            );
            return 0;
        };
        c_int::from(dns_configure_history_in_process(
            enabled != 0,
            retention_days,
            popular_count,
            popular_days,
        ))
    })
}

pub(crate) fn dns_history_query_in_process(request: &str) -> String {
    history::query(request, live_cache_stats_for(request))
}

/// Answers one lookup history request (the JSON contract decoded by
/// `Sources/Shared/QueryHistory.swift`). The caller owns the returned string
/// and must release it through `dns_history_free_json`. A NULL or non-UTF-8 request gets a
/// `{"status":"error"}` answer. NULL is returned only on panic.
///
/// # Safety
/// `request` must be NULL or a valid, NUL-terminated C string for the call
/// duration.
#[no_mangle]
pub unsafe extern "C" fn dns_history_query(request: *const c_char) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        let answer = match unsafe { cstr_to_string(request) } {
            Some(request) => history::query(&request, live_cache_stats_for(&request)),
            None => serde_json::json!({
                "status": "error",
                "reason": "request is NULL or not UTF-8",
            })
            .to_string(),
        };
        CString::new(answer).ok()
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => {
            log::error!("dns_history_query: answer contains a NUL byte");
            std::ptr::null_mut()
        }
        Err(_) => {
            log::error!("dns_history_query: panic");
            std::ptr::null_mut()
        }
    }
}

/// # Safety
/// `ptr` must be either NULL or a pointer previously returned by
/// `dns_history_query`. Passing any other value is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn dns_history_free_json(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller contract guarantees ptr came from `CString::into_raw`.
        let _ = unsafe { CString::from_raw(ptr) };
    }))
    .map_err(|_| log::error!("dns_history_free_json: panic"));
}

// ---- Configuration ABI (`macdns_config::abi`) -------------------------------
//
// Pure entry points: no disk, no runtime, no global state. They work before
// `dns_init` and in the App, which loads this dylib without starting the
// resolver. The protocol, its limits and its error codes live in
// `macdns_config::abi`. These exports only turn raw pointers into slices.

#[cfg(test)]
mod config_abi_domain_ffi_tests;
#[cfg(test)]
mod config_abi_ffi_tests;

// Makes the next configuration ABI call on this thread panic: validate, store
// or lock.
#[cfg(test)]
thread_local! {
    static CONFIG_ABI_PANIC_NEXT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Reads one `(ptr, len)` argument. A length above the slot's limit is never
/// turned into a slice, so an oversized or bogus length is rejected without
/// touching the memory behind it.
///
/// # Safety
/// A non-NULL `ptr` whose `len` is within `part`'s limit must be valid for
/// reads of `len` bytes for `'a`.
unsafe fn config_abi_part<'a>(
    ptr: *const u8,
    len: usize,
    part: macdns_config::abi::Part,
) -> macdns_config::abi::AbiPart<'a> {
    use macdns_config::abi::AbiPart;
    if ptr.is_null() {
        return if len == 0 {
            AbiPart::Absent
        } else {
            AbiPart::NullWithLength
        };
    }
    if len > part.limits().0 {
        return AbiPart::Oversized;
    }
    // SAFETY: the caller contract covers `ptr` for `len` bytes, and `len` is
    // at most 96 MiB, far below `isize::MAX`.
    AbiPart::Bytes(unsafe { std::slice::from_raw_parts(ptr, len) })
}

/// Runs one configuration validation op (`macdns_config::abi`): `meta` is the
/// `{"op": ...}` control object, `doc1` and `doc2` are the documents the op
/// reads, each `NULL, 0` when unused. Answers `{"ok": true, "data": ...}` or,
/// for an invalid request, `{"ok": false, "error": {"code", "part",
/// "message"}}`. The caller owns the returned string and must release it
/// through `dns_config_free_json`. NULL is returned only on panic or when the
/// crate breaks its own envelope contract.
///
/// # Safety
/// Each non-NULL pointer must be valid for reads of its length for the call
/// duration. The bytes need no NUL terminator.
#[no_mangle]
pub unsafe extern "C" fn dns_config_validate_json(
    meta_ptr: *const u8,
    meta_len: usize,
    doc1_ptr: *const u8,
    doc1_len: usize,
    doc2_ptr: *const u8,
    doc2_len: usize,
) -> *mut c_char {
    use macdns_config::abi::{self, Part};
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        #[cfg(test)]
        if CONFIG_ABI_PANIC_NEXT.with(|flag| flag.replace(false)) {
            panic!("dns_config_validate_json: injected test panic");
        }
        // SAFETY: forwarded caller contract.
        let (meta, doc1, doc2) = unsafe {
            (
                config_abi_part(meta_ptr, meta_len, Part::Meta),
                config_abi_part(doc1_ptr, doc1_len, Part::Doc1),
                config_abi_part(doc2_ptr, doc2_len, Part::Doc2),
            )
        };
        match abi::validate_json(meta, doc1, doc2) {
            Ok(answer) => CString::new(answer)
                .map_err(|_| log::error!("dns_config_validate_json: answer contains a NUL byte"))
                .ok(),
            Err(fault) => {
                log::error!("dns_config_validate_json: {}", fault);
                None
            }
        }
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_config_validate_json: panic");
            std::ptr::null_mut()
        }
    }
}

/// Releases a string returned by `dns_config_validate_json` or
/// `dns_config_store_json`. NULL is a no-op.
///
/// # Safety
/// `ptr` must be NULL or a pointer returned by one of those exports and not
/// yet released. Passing any other value is undefined behaviour.
#[no_mangle]
pub unsafe extern "C" fn dns_config_free_json(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if ptr.is_null() {
            return;
        }
        // SAFETY: caller contract guarantees ptr came from `CString::into_raw`.
        let _ = unsafe { CString::from_raw(ptr) };
    }))
    .map_err(|_| log::error!("dns_config_free_json: panic"));
}

// ---- end of configuration ABI -----------------------------------------------

// ---- Configuration store ABI and `state.json` lock (`macdns_config`) --------
//
// The persistence side of the configuration core. Unlike the validate ABI
// these touch the filesystem, but they still need no runtime and work in the
// App. Store ops report every lock, I/O and size failure inside
// `{"ok": true, "data": ...}` (`macdns_config::ops`). The lock and its token
// table live in `macdns_config::file_lock`.

#[cfg(test)]
mod config_normalization_ffi_tests;
#[cfg(test)]
mod config_revision_ffi_tests;
#[cfg(test)]
mod config_store_ffi_tests;

/// Runs one configuration store op (`macdns_config::abi`). Same arguments,
/// limits and envelopes as `dns_config_validate_json`: the answer is owned by
/// the caller and released through `dns_config_free_json`. NULL is returned
/// only on panic or when the crate breaks its own envelope contract.
///
/// # Safety
/// Each non-NULL pointer must be valid for reads of its length for the call
/// duration. The bytes need no NUL terminator.
#[no_mangle]
pub unsafe extern "C" fn dns_config_store_json(
    meta_ptr: *const u8,
    meta_len: usize,
    doc1_ptr: *const u8,
    doc1_len: usize,
    doc2_ptr: *const u8,
    doc2_len: usize,
) -> *mut c_char {
    use macdns_config::abi::{self, Part};
    let result = catch_unwind(AssertUnwindSafe(|| -> Option<CString> {
        #[cfg(test)]
        if CONFIG_ABI_PANIC_NEXT.with(|flag| flag.replace(false)) {
            panic!("dns_config_store_json: injected test panic");
        }
        // SAFETY: forwarded caller contract.
        let (meta, doc1, doc2) = unsafe {
            (
                config_abi_part(meta_ptr, meta_len, Part::Meta),
                config_abi_part(doc1_ptr, doc1_len, Part::Doc1),
                config_abi_part(doc2_ptr, doc2_len, Part::Doc2),
            )
        };
        let answer = blocklist_mutate_for_session(meta, doc1, doc2)
            .unwrap_or_else(|| abi::store_json(meta, doc1, doc2));
        match answer {
            Ok(answer) => CString::new(answer)
                .map_err(|_| log::error!("dns_config_store_json: answer contains a NUL byte"))
                .ok(),
            Err(fault) => {
                log::error!("dns_config_store_json: {}", fault);
                None
            }
        }
    }));
    match result {
        Ok(Some(answer)) => answer.into_raw(),
        Ok(None) => std::ptr::null_mut(),
        Err(_) => {
            log::error!("dns_config_store_json: panic");
            std::ptr::null_mut()
        }
    }
}

/// `blocklist_mutate` carrying `meta.expected_session`, which only the
/// resolver can check: `macdns_config` holds no session state. Under
/// `state.json.lock` and then `commit_guard`, the session is admitted as
/// `dns_configure_blocklist_from_state` admits it (`0` only while
/// `Stopped`, `G` only while `Serving(G)`), and the op runs with the field
/// removed. A retired session answers `{"status": "session_retired"}` and
/// writes nothing.
///
/// `None` hands the call to the op unchanged: any other op, or a meta whose
/// `expected_session` or `state_path` is not one the op could run with, which
/// the op then refuses as `invalid_argument` without writing.
fn blocklist_mutate_for_session(
    meta: macdns_config::abi::AbiPart<'_>,
    doc1: macdns_config::abi::AbiPart<'_>,
    doc2: macdns_config::abi::AbiPart<'_>,
) -> Option<Result<String, macdns_config::abi::InternalFault>> {
    use macdns_config::abi::{self, AbiPart};
    use macdns_config::json_codec::{self, RawJsonValue};

    let AbiPart::Bytes(bytes) = meta else {
        return None;
    };
    let text = std::str::from_utf8(bytes).ok()?;
    let RawJsonValue::Object(mut object) = json_codec::parse(text, abi::MAX_META_DEPTH).ok()?
    else {
        return None;
    };
    if object.get("op").and_then(RawJsonValue::as_str) != Some("blocklist_mutate") {
        return None;
    }
    let expected_session = match object.get("expected_session")? {
        RawJsonValue::Number(number) => u64::try_from(number.to_exact_i64()?).ok()?,
        _ => return None,
    };
    let state_path = std::path::PathBuf::from(object.get("state_path")?.as_str()?);
    macdns_config::file_lock::lock_path_for(&state_path).ok()?;
    object.remove("expected_session");
    let pure_meta =
        json_codec::to_lexeme_json_text(&RawJsonValue::Object(object), abi::MAX_META_BYTES, false)?;

    let envelope =
        |data: serde_json::Value| Ok(serde_json::json!({"ok": true, "data": data}).to_string());
    Some(
        match blocklist_scheduler::run_admitted_state_mutation(
            &state_path,
            expected_session,
            || abi::store_json(AbiPart::Bytes(pure_meta.as_bytes()), doc1, doc2),
        ) {
            blocklist_scheduler::AdmittedMutation::Ran(answer) => answer,
            blocklist_scheduler::AdmittedMutation::SessionRetired => {
                envelope(serde_json::json!({"status": "session_retired"}))
            }
            blocklist_scheduler::AdmittedMutation::LockFailed(reason) => {
                envelope(serde_json::json!({"status": "io_failure", "reason": reason}))
            }
        },
    )
}

/// Blocks until this thread holds the exclusive lock on `state_path`
/// (`flock` on `<state_path>.lock`, created `0600`, reentrant per thread,
/// parent directory never created). Returns a positive token for
/// `dns_config_lock_release`, or `-1` when the path is refused, the lock
/// cannot be taken, or on panic. The reason is logged.
///
/// # Safety
/// `state_path` must be NULL or a valid NUL-terminated C string for the call
/// duration.
#[no_mangle]
pub unsafe extern "C" fn dns_config_lock_acquire(state_path: *const c_char) -> i64 {
    catch_unwind(AssertUnwindSafe(|| {
        #[cfg(test)]
        if CONFIG_ABI_PANIC_NEXT.with(|flag| flag.replace(false)) {
            panic!("dns_config_lock_acquire: injected test panic");
        }
        // SAFETY: forwarded caller contract.
        let Some(path) = (unsafe { cstr_to_string(state_path) }) else {
            log::error!("dns_config_lock_acquire: state_path is NULL or not UTF-8");
            return -1;
        };
        match macdns_config::file_lock::acquire_token(std::path::Path::new(&path)) {
            Ok(token) => token,
            Err(error) => {
                log::error!("dns_config_lock_acquire: {}", error);
                -1
            }
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_config_lock_acquire: panic");
        -1
    })
}

/// Releases the acquisition `token` stands for, from any thread. The `flock`
/// is released with the thread's last acquisition of that lock. Returns `1`,
/// or `-1` for a token that is not held (never issued or already released)
/// and on panic.
#[no_mangle]
pub extern "C" fn dns_config_lock_release(token: i64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        #[cfg(test)]
        if CONFIG_ABI_PANIC_NEXT.with(|flag| flag.replace(false)) {
            panic!("dns_config_lock_release: injected test panic");
        }
        match macdns_config::file_lock::release_token(token) {
            Ok(()) => 1,
            Err(error) => {
                log::error!("dns_config_lock_release: {}", error);
                -1
            }
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_config_lock_release: panic");
        -1
    })
}

// ---- end of configuration store ABI -----------------------------------------

/// Deletes every stored lookup: pending events, the database file and its
/// `-wal`/`-shm` sidecars, then, while history is on, recreates an empty
/// database. Works while history is off too. Waits up to 5 s
/// for the writer. Returns 1 when done, 0 when no store is configured yet
/// (`dns_configure_history` never ran with a path), it failed, timed out or
/// panicked.
pub(crate) fn dns_history_clear_in_process() -> bool {
    history::clear()
}

#[no_mangle]
pub extern "C" fn dns_history_clear() -> c_int {
    catch_ffi_panic("dns_history_clear", || {
        c_int::from(dns_history_clear_in_process())
    })
}

/// The live cache figures a `summary` needs. Other kinds never read them, and
/// a stopped resolver has no cache, so both answer zeros with prefetch off.
fn live_cache_stats_for(request: &str) -> history::LiveCacheStats {
    #[derive(serde::Deserialize)]
    struct Kind {
        kind: String,
    }
    let is_summary = serde_json::from_str::<Kind>(request).is_ok_and(|r| r.kind == "summary");
    match get_state() {
        Some(state) if is_summary => history::LiveCacheStats {
            prefetching: config::current().prefetch,
            ..live_cache_stats(&state.cache, &history::popular(), std::time::Instant::now())
        },
        _ => history::LiveCacheStats::default(),
    }
}

/// Counts the popular keys with a fresh cache entry and sums one refresh per
/// original TTL over them. Iterates the cache without `get`, so reading the
/// figures never marks an entry used.
fn live_cache_stats(
    cache: &DnsCache,
    popular: &std::collections::HashSet<cache::CacheKey>,
    now: std::time::Instant,
) -> history::LiveCacheStats {
    let mut stats = history::LiveCacheStats::default();
    if popular.is_empty() {
        return stats;
    }
    for (key, entry) in cache.iter() {
        if entry.expires_at <= now || !popular.contains(key.as_ref()) {
            continue;
        }
        stats.in_cache += 1;
        if entry.original_ttl_secs > 0 {
            stats.refreshes_per_second += 1.0 / f64::from(entry.original_ttl_secs);
        }
    }
    stats
}

/// Writes the live cache to the configured dump path without tearing the
/// runtime down. Called hourly so a SIGKILL, panic or kernel OOM loses at most
/// one hour of warm-cache work instead of the whole session.
///
/// Returns the number of entries written, saturated at `c_int::MAX`. Returns
/// -1 when persistence is disabled (no path configured), state is not
/// initialized, a newer cache generation superseded the dump, or the snapshot
/// failed (already logged). Returns -2 when the write outlived
/// `PERIODIC_SNAPSHOT_TIMEOUT`, and -3 when a previous writer is still running
/// and this call was coalesced into it. Safe to call on any thread: it bridges
/// onto the Tokio runtime through `block_on`, like the `dns_shutdown` snapshot.
#[no_mangle]
pub extern "C" fn dns_snapshot_cache() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let (state, path_buf, epoch, writer) = {
            let _dump = cache_dump_lock();
            let Some(path) = current_cache_path() else {
                return -1;
            };
            let Some(state) = get_state() else {
                return -1;
            };
            // Single-flight: the host's own guard releases when this call returns,
            // which after a timeout is long before the abandoned write finishes.
            let Some(writer) = SnapshotWriterGuard::try_acquire() else {
                log::info!(
                    "resolver cache snapshot already running; this call was coalesced into it"
                );
                return SNAPSHOT_BUSY;
            };
            let epoch = CACHE_SNAPSHOT_EPOCH.load(Ordering::Acquire);
            (state, path.as_ref().clone(), epoch, writer)
        };
        #[cfg(test)]
        trigger_pause_hook(&TEST_SNAPSHOT_BEFORE_WRITE_HOOK);
        let cache = state.cache.clone();
        snapshot_with_deadline(PERIODIC_SNAPSHOT_TIMEOUT, async move {
            // Drain moka's write queue first so the snapshot iterator sees
            // the logical cache state.
            cache.flush_pending().await;
            tokio::task::spawn_blocking(move || {
                // Ownership is released only when the write really ends, not
                // when the deadline above gives up on it.
                let _writer = writer;
                snapshot_cache_blocking(cache, path_buf, "dump.tmp".into(), epoch)
            })
            .await
        })
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_snapshot_cache: panic");
        -1
    })
}

// --- Maintenance timer (F1A-01): hourly `dns_snapshot_cache` in `maintenance.rs` ---

pub(crate) fn dns_start_maintenance_timer_in_process() {
    install_ffi_logger();
    maintenance::start_timer();
}

pub(crate) fn dns_stop_maintenance_timer_in_process() {
    maintenance::stop_timer();
}

/// Arms the hourly cache-snapshot timer on the persistent process runtime. The
/// first tick fires one hour after the first call. Idempotent: a later call,
/// and any resolver stop or start, keeps the armed timer and its origin.
/// Returns `1`, or `-1` on panic.
#[no_mangle]
pub extern "C" fn dns_start_maintenance_timer() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        dns_start_maintenance_timer_in_process();
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_start_maintenance_timer: panic");
        -1
    })
}

/// Disarms the maintenance timer. A snapshot already running finishes on its
/// own. Idempotent. Returns `1`, or `-1` on panic.
#[no_mangle]
pub extern "C" fn dns_stop_maintenance_timer() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        dns_stop_maintenance_timer_in_process();
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_stop_maintenance_timer: panic");
        -1
    })
}

/// Clears every maintenance override and the observer, lets a parked tick
/// through and waits up to 2 s for it to finish. Returns `1` when idle, `0` on
/// timeout, `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_maintenance_reset() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        c_int::from(maintenance::hooks::reset(Duration::from_secs(2)))
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_maintenance_reset: panic");
        -1
    })
}

/// Configures the next ticks. `running_override`: `-1` reads the real
/// resolver state, `0` forces stopped, `1` forces serving. With
/// `use_injected_raw_code` the tick maps `injected_raw_code` as if
/// `dns_snapshot_cache` had returned it. With `hold_on_barrier` each tick parks
/// before reading the resolver state until `dns_test_maintenance_release_barrier`.
/// Returns `1`, or `-1` for another `running_override` or on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_maintenance_configure(
    running_override: c_int,
    use_injected_raw_code: bool,
    injected_raw_code: c_int,
    hold_on_barrier: bool,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let running = match running_override {
            -1 => None,
            0 => Some(false),
            1 => Some(true),
            _ => return -1,
        };
        let injected = use_injected_raw_code.then_some(injected_raw_code);
        maintenance::hooks::configure(running, injected, hold_on_barrier);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_maintenance_configure: panic");
        -1
    })
}

/// Installs (or, with NULL, clears) the tick observer:
/// `cb(event_kind, outcome_kind, entries, on_main_thread, ctx)`. `event_kind`:
/// `1` Enqueued, `2` SnapshotEntered, `3` Completed. `outcome_kind` (Completed
/// only): `0` Skipped, `1` Coalesced, `2` Wrote (`entries`), `3` TimedOut, `4`
/// Busy, `5` Failed. Enqueued and Coalesced fire on the `trigger_tick` caller
/// before it returns. Returns `1`, or `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_maintenance_set_observer(
    cb: Option<maintenance::hooks::Observer>,
    ctx: *mut std::os::raw::c_void,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        maintenance::hooks::set_observer(cb, ctx);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_maintenance_set_observer: panic");
        -1
    })
}

/// Runs one tick exactly as the hourly timer does. Returns `1`, or `-1` on
/// panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_maintenance_trigger_tick() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        maintenance::tick();
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_maintenance_trigger_tick: panic");
        -1
    })
}

/// Waits up to `timeout_ms` for a tick parked on the barrier. Returns `1` when
/// one is parked, `0` on timeout, `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_maintenance_wait_barrier_reached(timeout_ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        c_int::from(maintenance::hooks::wait_barrier_reached(
            Duration::from_millis(timeout_ms),
        ))
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_maintenance_wait_barrier_reached: panic");
        -1
    })
}

/// Lets one parked tick through the barrier. Returns `1`, or `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_maintenance_release_barrier() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        maintenance::hooks::release_barrier();
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_maintenance_release_barrier: panic");
        -1
    })
}

// --- End maintenance timer (F1A-01) ---

/// Runs one periodic snapshot attempt under `deadline` and maps it onto the
/// FFI return code.
///
/// The deadline bounds only the *wait*: an abandoned write keeps running on the
/// blocking pool and still publishes through the epoch check in
/// `snapshot_cache_blocking`, exactly like the shutdown path. Without it the
/// caller thread stays pinned for as long as iteration, serialization, gzip and
/// fsync of a 200 MB cache take.
fn snapshot_with_deadline<F>(deadline: Duration, work: F) -> c_int
where
    F: std::future::Future<Output = SnapshotAttempt> + Send + 'static,
{
    match process_block_on(async move { tokio::time::timeout(deadline, work).await }) {
        Ok(Ok(Ok(Ok(Some(n))))) => {
            log::info!("resolver cache snapshot wrote {} entries (periodic)", n);
            snapshot_count_to_c_int(n)
        }
        Ok(Ok(Ok(Ok(None)))) => {
            log::info!("resolver cache snapshot skipped because cache generation changed");
            -1
        }
        Ok(Ok(Ok(Err(e)))) => {
            log::warn!("resolver cache snapshot failed (periodic): {}", e);
            -1
        }
        Ok(Ok(Err(e))) => {
            log::warn!("resolver cache snapshot task failed (periodic): {}", e);
            -1
        }
        Ok(Err(_)) => {
            log::warn!(
                "resolver cache snapshot timed out after {:?} (periodic); write continues in background",
                deadline
            );
            SNAPSHOT_TIMED_OUT
        }
        Err(e) => {
            log::warn!("resolver cache snapshot block_on failed (periodic): {}", e);
            -1
        }
    }
}

fn snapshot_count_to_c_int(n: usize) -> c_int {
    c_int::try_from(n).unwrap_or(c_int::MAX)
}

/// Flushes infrastructure state across caches and upstream connections. After
/// a network transition the upstream state negotiated on the previous network
/// (H2 connections, RTT estimates, EDNS probe results, forward-zone UDP
/// sockets) is stale, and keeping it makes the first query after a roam pay the
/// full failure and rebuild path. This call:
///   1. Drops every cached answer so validation re-runs on the new network
///      (critical after roaming into a captive portal or a network that
///      rewrites DNS).
///   2. Rebuilds every `ProviderPool` connection so DoH H2 streams
///      re-handshake with fresh RTT/EDNS state.
///   3. Rebuilds every forward-zone resolver so their UDP sockets bind to
///      the new default route.
///   4. Rebuilds the global forwarding resolver, when forwarding is on, for
///      the same reason.
///
/// It acts only on the generation serving when it is called. A call whose
/// generation is retired before it takes `LIFECYCLE_LOCK` does nothing, so it
/// never reaches a session restarted in the meantime. The App's manual flush
/// does not take this path: `dns_flush_cache` runs the same rebuild on the
/// session it captured.
///
/// A failed forwarding rebuild is non-fatal: the old resolver is kept so
/// forwarding does not silently disappear.
pub(crate) fn dns_notify_network_change_in_process() {
    // The serving generation is read before logging or waiting for the
    // lock, so a call made by a generation that stops and restarts in the
    // meantime acts on nothing instead of on the restarted session.
    let active_gen = ACTIVE_SESSION_GENERATION.load(Ordering::Acquire);
    if active_gen == 0 {
        return;
    }
    log::debug!("flushing caches and rebuilding resolvers");
    #[cfg(test)]
    trigger_pause_hook(&TEST_NETWORK_CHANGE_BEFORE_LOCK_HOOK);
    // Every step below blocks on the runtime and can outlive its session.
    // Capture both halves once so nothing here reaches into a session that
    // started while this call was running.
    let Some((session_generation, s, scope)) = ({
        let _lifecycle = lifecycle_lock();
        match lifecycle_and_dump_token() {
            (SessionLifecycleSnapshot::Serving(generation), token) if generation == active_gen => {
                #[cfg(test)]
                trigger_pause_hook(&TEST_NETWORK_CHANGE_AFTER_ADMISSION_HOOK);
                match (get_state(), runtime::active_scope_for_session(active_gen)) {
                    (Some(state), Some(scope)) => Some((token, state, scope)),
                    _ => None,
                }
            }
            _ => None,
        }
    }) else {
        return;
    };

    clear_live_cache_sync(&s, "network change");

    #[cfg(test)]
    trigger_pause_hook(&TEST_NETWORK_CHANGE_AFTER_CACHE_CLEAR_HOOK);

    remove_cache_dump_for_session(session_generation, "network change");

    rebuild_upstreams_for_session(session_generation, active_gen, &s, &scope, "network change");
}

#[no_mangle]
pub extern "C" fn dns_notify_network_change() {
    let _ = catch_unwind(AssertUnwindSafe(dns_notify_network_change_in_process))
        .map_err(|_| log::error!("dns_notify_network_change: panic"));
}

/// Rebuilds the upstreams of one captured session: every provider connection,
/// every forward zone resolver and the forwarding resolver. The caller
/// captured `session_generation`, `active_gen`, `s` and `scope` together under
/// `LIFECYCLE_LOCK`. Each step first checks that this session still serves and
/// returns once it does not, so the rebuild never reaches a later session.
fn rebuild_upstreams_for_session(
    session_generation: u64,
    active_gen: u64,
    s: &ModuleState,
    scope: &Arc<runtime::SessionScope>,
    reason: &str,
) {
    let still_serving = || {
        session_is_current(session_generation)
            && is_serving_session(active_gen)
            && !scope.is_closed()
    };
    if !still_serving() {
        return;
    }

    s.pool.close_family_gates_for_network_change();
    s.pool
        .rebuild_all_conns_for_session(reason, active_gen, scope);
    // Re-close after every slot generation has advanced so stale
    // in-flight events from the previous network cannot seed a
    // fresh family-gate window between the first close and rebuild.
    s.pool.close_family_gates_for_network_change();

    let zones_rebuilt = {
        let _lifecycle = lifecycle_lock();
        if !still_serving() {
            return;
        }
        let current = s.policy.load_full();
        let (zones, rebuilt) = current
            .zones
            .rebuilt_copy_with_scope(Some(Arc::clone(scope)));
        s.policy
            .store(Arc::new(crate::policy::RuntimePolicySnapshot {
                overrides: current.overrides.clone(),
                zones: Arc::new(zones),
            }));
        rebuilt
    };
    if zones_rebuilt > 0 {
        log::info!("zones: {} resolvers rebuilt ({})", zones_rebuilt, reason);
    }

    let forward_rebuild = {
        let _lifecycle = lifecycle_lock();
        if !still_serving() {
            return;
        }
        let generation = s.forward_generation.load(Ordering::Acquire);
        let snapshot = s.forward.load_full();
        snapshot
            .as_ref()
            .as_ref()
            .map(|existing| (generation, existing.servers.clone()))
    };
    if let Some((generation, servers)) = forward_rebuild {
        match ForwardResolver::new_with_scope(&servers, Arc::clone(scope)) {
            Ok(new) => {
                if still_serving() && publish_forward_rebuild_if_current(s, generation, new) {
                    log::info!("forwarding resolver rebuilt ({})", reason);
                } else {
                    log::debug!("discarded stale forwarding rebuild ({})", reason);
                }
            }
            Err(e) => log::warn!(
                "forwarding rebuild failed, keeping previous resolver: {}",
                e
            ),
        }
    }
}

/// Redirects all DoH providers to a local HTTPS/HTTP2 test endpoint with a
/// custom PEM CA root bundle. Available only when built with `test-hooks`.
/// Returns `1` on success, `-1` on any error (NULL, invalid UTF-8, invalid URL,
/// non-loopback host, invalid PEM) or panic.
///
/// # Safety
/// `url` and `ca_pem` must be valid, NUL-terminated UTF-8 C strings for the
/// call duration.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn dns_test_set_local_doh_upstream(
    url: *const c_char,
    ca_pem: *const c_char,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(url) = (unsafe { cstr_to_string(url) }) else {
            return -1;
        };
        let Some(ca_pem) = (unsafe { cstr_to_string(ca_pem) }) else {
            return -1;
        };
        match providers::set_local_doh_upstream(&url, &ca_pem) {
            Ok(()) => 1,
            Err(e) => {
                log::warn!("dns_test_set_local_doh_upstream: {}", e);
                -1
            }
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_set_local_doh_upstream: panic");
        -1
    })
}

/// Clears any local DoH upstream override installed by
/// `dns_test_set_local_doh_upstream`. Returns `1` on success, `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_clear_local_doh_upstream() -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        providers::clear_local_doh_upstream();
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_clear_local_doh_upstream: panic");
        -1
    })
}

/// Overrides the base URL used by `blocklist_scheduler::sources::hagezi_urls`.
/// Passing NULL or an empty string clears the override and returns `1`. Any
/// non-empty string must be a valid `http://` or `https://` URL with a loopback
/// host (`localhost`, `127.0.0.0/8`, or `[::1]`). Returns `1` on success, `-1`
/// on invalid UTF-8, invalid/non-loopback URL, or panic.
///
/// # Safety
/// `url` must be NULL or a valid, NUL-terminated UTF-8 C string for the call
/// duration.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn dns_test_set_blocklist_base_url(url: *const c_char) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if url.is_null() {
            blocklist_scheduler::sources::set_base_url_override(None);
            return 1;
        }
        let Some(parsed) = (unsafe { cstr_to_string(url) }) else {
            return -1;
        };
        if parsed.is_empty() {
            blocklist_scheduler::sources::set_base_url_override(None);
            return 1;
        }
        match blocklist_scheduler::sources::set_validated_base_url_override(&parsed) {
            Ok(()) => 1,
            Err(e) => {
                log::warn!("dns_test_set_blocklist_base_url: {}", e);
                -1
            }
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_set_blocklist_base_url: panic");
        -1
    })
}

/// Overrides the default shutdown deadline used by `dns_shutdown`. Passing `0`
/// restores the default `5000 ms`. Returns `1` on success, `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_set_shutdown_deadline_ms(ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        set_shutdown_deadline_ms(ms);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_set_shutdown_deadline_ms: panic");
        -1
    })
}

/// Injects an artificial delay in `history::writer::Writer::flush` to exercise
/// delayed writer acknowledgement across shutdown deadlines. Returns `1` on
/// success, `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_set_history_flush_delay_ms(ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        history::set_flush_delay_ms(ms);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_set_history_flush_delay_ms: panic");
        -1
    })
}

/// While `hold` is non-zero, a generation finalizer parks before it publishes
/// `Stopped`, so a stop that returned `0` stays `Draining` until the hold is
/// released with `hold = 0`. Returns `1` on success, `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_hold_drain_finalizer(hold: c_int) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        set_finalizer_hold(hold != 0);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_hold_drain_finalizer: panic");
        -1
    })
}

/// Injects an artificial delay inside `dns_init` while holding `LIFECYCLE_LOCK`
/// to exercise shutdown contention during initialization. Returns `1` on
/// success, `-1` on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_set_init_restore_delay_ms(ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        set_init_restore_delay_ms(ms);
        1
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_set_init_restore_delay_ms: panic");
        -1
    })
}

// --- Blocked-query log sampler test hooks (F1A-02) ---

/// Installs a fresh test sampler with `limit` lines per `window_ms` window for
/// `dns_test_blocked_emit_at`. The production sampler is never touched.
/// Returns `1` on success, `-1` when either value is zero, or on panic.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub extern "C" fn dns_test_blocked_sampler_configure(limit: u32, window_ms: u64) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if blocklist::test_sampler_configure(limit, window_ms) {
            1
        } else {
            -1
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_blocked_sampler_configure: panic");
        -1
    })
}

/// Runs one blocked observation at the manual time `now_ms` through the test
/// sampler and the callback registered with `dns_set_blocked_sampled_callback`,
/// synchronously on the caller's thread. Returns `1` on success, `-1` on a NULL
/// or non-UTF-8 argument, no configured test sampler, or panic.
///
/// # Safety
/// `domain`, `rule` and `category` must be valid, NUL-terminated C strings for
/// the call duration.
#[cfg(feature = "test-hooks")]
#[no_mangle]
pub unsafe extern "C" fn dns_test_blocked_emit_at(
    now_ms: u64,
    domain: *const c_char,
    rule: *const c_char,
    category: *const c_char,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let (Some(domain), Some(rule), Some(category)) = (
            unsafe { cstr_to_string(domain) },
            unsafe { cstr_to_string(rule) },
            unsafe { cstr_to_string(category) },
        ) else {
            return -1;
        };
        if blocklist::test_sampler_emit_at(now_ms, &domain, &rule, &category) {
            1
        } else {
            -1
        }
    }))
    .unwrap_or_else(|_| {
        log::error!("dns_test_blocked_emit_at: panic");
        -1
    })
}

#[cfg(all(test, feature = "test-hooks"))]
mod blocked_sampler_hook_tests {
    use super::*;

    #[test]
    fn blocked_sampler_hooks_reject_invalid_input_and_accept_valid_input() {
        let _guard = blocklist::test_lock();
        let name = CString::new("x.hook-ffi.example").unwrap();
        let rule = CString::new("example").unwrap();
        let bad_utf8 = CString::new(vec![0xff_u8, 0xfe]).unwrap();

        assert_eq!(dns_test_blocked_sampler_configure(0, 1_000), -1);
        assert_eq!(dns_test_blocked_sampler_configure(2, 0), -1);
        assert_eq!(dns_test_blocked_sampler_configure(2, 1_000), 1);
        for (d, r, c) in [
            (std::ptr::null(), rule.as_ptr(), rule.as_ptr()),
            (name.as_ptr(), std::ptr::null(), rule.as_ptr()),
            (name.as_ptr(), rule.as_ptr(), std::ptr::null()),
            (bad_utf8.as_ptr(), rule.as_ptr(), rule.as_ptr()),
        ] {
            assert_eq!(unsafe { dns_test_blocked_emit_at(0, d, r, c) }, -1);
        }
        assert_eq!(dns_set_blocked_sampled_callback(None), 1);
        assert_eq!(
            unsafe { dns_test_blocked_emit_at(0, name.as_ptr(), rule.as_ptr(), rule.as_ptr()) },
            1
        );
    }
}

// --- End blocked-query log sampler test hooks (F1A-02) ---

#[cfg(test)]
mod ffi_tests {
    use super::*;

    // Lifecycle tests share the process-wide module state slot. Without
    // serialization `cargo test`'s parallel runner can interleave a
    // `full_init_then_shutdown` test with one that asserts pre-init state
    // and observe the half-initialized world. The lock is the state slot's
    // own, so query tests that install a state are serialized with these.
    fn ffi_lock() -> std::sync::MutexGuard<'static, ()> {
        crate::state::test_lock()
    }

    /// Ensures `dns_shutdown` runs even if a later assert in the test panics,
    /// otherwise the leaked tokio runtime and bound port contaminate the next
    /// FFI test that takes `ffi_lock()`.
    struct InitGuard;
    impl Drop for InitGuard {
        fn drop(&mut self) {
            dns_shutdown(0);
        }
    }

    #[test]
    fn rejected_policy_snapshot_keeps_previous_policy_active() {
        let _guard = ffi_lock();
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _init = InitGuard;

        let good = CString::new(
            r#"{"overrides":[{"domain":"a.example","qtype":"A","value":"10.0.0.1"}],
                "forwardZones":[{"domain":"corp.local","forwardIP":"10.0.0.53"}]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(good.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );

        let state = get_state().expect("state after init");
        assert!(state
            .policy
            .load()
            .overrides
            .get_exact("a.example", hickory_proto::rr::RecordType::A)
            .is_some());

        // A snapshot whose second record is invalid must be refused whole.
        let bad = CString::new(
            r#"{"overrides":[{"domain":"b.example","qtype":"A","value":"10.0.0.2"},
                             {"domain":"c.example","qtype":"A","value":"not-an-ip"}],
                "forwardZones":[]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(bad.as_ptr(), std::ptr::null_mut(), 0) },
            0
        );

        let policy = state.policy.load();
        assert!(policy
            .overrides
            .get_exact("a.example", hickory_proto::rr::RecordType::A)
            .is_some());
        assert!(policy
            .overrides
            .get_exact("b.example", hickory_proto::rr::RecordType::A)
            .is_none());
        assert!(policy.zones.entry_for("host.corp.local").is_some());
    }

    #[test]
    fn policy_snapshot_reports_the_offending_entry_to_the_caller() {
        let bad = CString::new(
            r#"{"overrides":[{"domain":"good.example","qtype":"A","value":"10.0.0.1"},
                             {"domain":"bad.example","qtype":"A","value":"not-an-ip"}],
                "forwardZones":[]}"#,
        )
        .unwrap();

        let mut buffer = [0 as c_char; 256];
        let applied =
            unsafe { dns_apply_policy_snapshot(bad.as_ptr(), buffer.as_mut_ptr(), buffer.len()) };
        assert_eq!(applied, 0);

        let reported = unsafe { CStr::from_ptr(buffer.as_ptr()) }
            .to_string_lossy()
            .into_owned();
        assert!(
            reported.contains("bad.example"),
            "rejection {reported:?} must name the offending entry"
        );
        assert!(
            !reported.contains("good.example"),
            "rejection {reported:?} must not blame the valid entry"
        );
    }

    #[test]
    fn policy_snapshot_truncates_a_rejection_that_does_not_fit() {
        let bad = CString::new(
            r#"{"overrides":[{"domain":"averylongdomainnamethatdoesnotfit.example",
                              "qtype":"A","value":"not-an-ip"}],
                "forwardZones":[]}"#,
        )
        .unwrap();

        let mut buffer = [0x7f as c_char; 16];
        let applied =
            unsafe { dns_apply_policy_snapshot(bad.as_ptr(), buffer.as_mut_ptr(), buffer.len()) };
        assert_eq!(applied, 0);

        let reported = unsafe { CStr::from_ptr(buffer.as_ptr()) };
        assert!(reported.to_bytes().len() < buffer.len());
        assert!(reported.to_string_lossy().starts_with("override "));
    }

    /// A query holds the snapshot `Arc` it loaded for the whole request.
    /// Publishing a new policy must leave that pinned copy untouched, or an
    /// in-flight query would see half of the next configuration.
    #[test]
    fn policy_snapshot_publication_does_not_mutate_a_pinned_snapshot() {
        let _guard = ffi_lock();
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _init = InitGuard;
        let state = get_state().expect("state after init");
        let pinned = state.policy.load_full();

        let policy = CString::new(
            r#"{"overrides":[{"domain":"pinned.example","qtype":"A","value":"192.0.2.1"}],
                "forwardZones":[{"domain":"pinned.local","forwardIP":"10.0.0.53"}]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );

        assert!(pinned
            .overrides
            .get_exact("pinned.example", RecordType::A)
            .is_none());
        assert!(pinned.zones.entry_for("host.pinned.local").is_none());
        let published = state.policy.load();
        assert!(published
            .overrides
            .get_exact("pinned.example", RecordType::A)
            .is_some());
        assert!(published.zones.entry_for("host.pinned.local").is_some());
    }

    /// Owner-name and CNAME-conflict rejection at the FFI boundary: the whole
    /// snapshot is refused and nothing from it reaches the live policy.
    #[test]
    fn policy_snapshot_rejects_invalid_owner_and_cname_conflict() {
        let _guard = ffi_lock();
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _init = InitGuard;
        let state = get_state().expect("state after init");

        for json in [
            r#"{"overrides":[{"domain":"alias.example","qtype":"CNAME","value":"target.example"},
                             {"domain":"alias.example","qtype":"A","value":"192.0.2.1"}],
                "forwardZones":[]}"#,
            r#"{"overrides":[{"domain":"bad_domain.example","qtype":"A","value":"192.0.2.1"}],
                "forwardZones":[]}"#,
        ] {
            let policy = CString::new(json).unwrap();
            assert_eq!(
                unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) },
                0,
                "{json} must be refused whole"
            );
        }

        let policy = state.policy.load();
        assert!(policy
            .overrides
            .get_exact("alias.example", RecordType::CNAME)
            .is_none());
        assert!(policy
            .overrides
            .get_exact("bad_domain.example", RecordType::A)
            .is_none());
    }

    #[test]
    fn policy_snapshot_rejects_invalid_input_without_state() {
        let _guard = ffi_lock();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(std::ptr::null(), std::ptr::null_mut(), 0) },
            0
        );
    }

    /// Reserves a loopback port that is currently free for both UDP and TCP,
    /// so tests do not flake on a hardcoded port already in use. The kernel
    /// picks the UDP number without looking at TCP, and tests outside
    /// `ffi_lock()` open TCP sockets in parallel, so a number taken on TCP is
    /// skipped rather than treated as a failure.
    fn pick_test_port() -> u16 {
        use std::net::{Ipv4Addr, TcpListener, UdpSocket};
        for _ in 0..64 {
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve udp port");
            let port = udp.local_addr().expect("udp local_addr").port();
            if TcpListener::bind((Ipv4Addr::LOCALHOST, port)).is_ok() {
                return port;
            }
        }
        panic!("no loopback port is free for both UDP and TCP");
    }

    fn enable_test_forwarding(server: &str) -> c_int {
        let server = CString::new(server).unwrap();
        let pointers = [server.as_ptr()];
        unsafe { dns_enable_forwarding(pointers.as_ptr(), 1) }
    }

    /// Sends a real DNS query to the listener started by `dns_init` and
    /// returns the response wire.
    fn query_listener(port: u16, name: &str, qtype: u16) -> Option<Vec<u8>> {
        use std::net::{Ipv4Addr, UdpSocket};

        let mut wire = vec![
            0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.trim_end_matches('.').split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);
        wire.extend_from_slice(&qtype.to_be_bytes());
        wire.extend_from_slice(&1u16.to_be_bytes());

        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
        socket
            .set_read_timeout(Some(std::time::Duration::from_secs(3)))
            .ok()?;
        socket.send_to(&wire, (Ipv4Addr::LOCALHOST, port)).ok()?;

        let mut buf = [0u8; 4096];
        let (len, _) = socket.recv_from(&mut buf).ok()?;
        Some(buf[..len].to_vec())
    }

    fn response_code(wire: &[u8]) -> u8 {
        wire[3] & 0x0F
    }

    fn first_a_record(wire: &[u8]) -> Option<std::net::Ipv4Addr> {
        let msg = hickory_proto::op::Message::from_vec(wire).ok()?;
        msg.answers.iter().find_map(|r| match &r.data {
            hickory_proto::rr::RData::A(a) => Some(a.0),
            _ => None,
        })
    }

    /// An override must win over the built-in special-use table covering the
    /// same name: `.test` is an RFC 6761 name the resolver never sends
    /// upstream, and an operator override still has to answer it.
    #[test]
    fn override_wins_over_builtin_special_use_on_the_wire() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;

        let policy = CString::new(
            r#"{"overrides":[{"domain":"host.corp.test","qtype":"A","value":"10.9.9.9"}],
                "forwardZones":[]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );

        let wire = query_listener(port, "host.corp.test", 1).expect("response");
        assert_eq!(response_code(&wire), 0, "override must answer NOERROR");
        assert_eq!(
            first_a_record(&wire),
            Some(std::net::Ipv4Addr::new(10, 9, 9, 9))
        );
    }

    /// The rebinding filter must never touch an operator-configured answer.
    /// An override is the documented remediation for a name that legitimately
    /// resolves into private space (`docs/DNS_REBINDING_DEFENSE.md`), so it has
    /// to reach the client verbatim.
    #[test]
    fn override_private_address_survives_rebinding_filter_on_the_wire() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;

        let policy = CString::new(
            r#"{"overrides":[{"domain":"nas.rebind.test","qtype":"A","value":"192.168.1.10"}],
                "forwardZones":[]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );

        let wire = query_listener(port, "nas.rebind.test", 1).expect("response");
        assert_eq!(response_code(&wire), 0, "override must answer NOERROR");
        assert_eq!(
            first_a_record(&wire),
            Some(std::net::Ipv4Addr::new(192, 168, 1, 10)),
            "an operator-configured private address must not be stripped"
        );
    }

    /// Built-in special-use handling must apply without any user route.
    #[test]
    fn builtin_special_use_zone_answers_on_the_wire() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;

        let wire = query_listener(port, "printer.invalid", 1).expect("response");
        // RFC 6761: `.invalid` is always NXDOMAIN, never sent upstream.
        assert_eq!(response_code(&wire), 3);
    }

    /// Sends one `dns_history_query` request and frees the answer through
    /// `dns_history_free_json`, as the agent does.
    fn history_query(request: &str) -> serde_json::Value {
        let request = CString::new(request).unwrap();
        let raw = unsafe { dns_history_query(request.as_ptr()) };
        assert!(!raw.is_null(), "a request always gets a JSON answer");
        let json = unsafe { CStr::from_ptr(raw) }.to_str().unwrap().to_owned();
        unsafe { dns_history_free_json(raw) };
        serde_json::from_str(&json).unwrap()
    }

    fn history_log_names() -> Vec<String> {
        let log = history_query(
            r#"{"kind":"log","result":"all","query":"history-ffi","limit":50,"beforeId":null}"#,
        );
        assert_eq!(log["status"], "ok", "{log}");
        log["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_owned())
            .collect()
    }

    /// Owns the process-wide history for one test: captures stay off so
    /// lookups reach the store, and the drop turns history off again so later
    /// tests never write into a deleted directory.
    struct HistoryGuard {
        _no_capture: std::sync::MutexGuard<'static, ()>,
        dir: tempfile::TempDir,
    }

    impl HistoryGuard {
        fn enable() -> Self {
            let guard = Self {
                _no_capture: crate::history::capture::suspend(),
                dir: tempfile::TempDir::new().unwrap(),
            };
            let path = CString::new(
                guard
                    .dir
                    .path()
                    .join("query-history.sqlite")
                    .to_str()
                    .unwrap(),
            )
            .unwrap();
            unsafe { dns_set_history_path(path.as_ptr()) };
            assert_eq!(dns_configure_history(1, 30, 0, 7), 1);
            guard
        }
    }

    /// Commits every recorded lookup, waiting up to 2 s for the writer.
    /// Without a writer there is nothing to commit.
    fn flush_history() -> bool {
        match crate::history::begin_flush_wait(Duration::from_secs(2)) {
            crate::history::FlushWaitOutcome::Completed { ok } => ok,
            crate::history::FlushWaitOutcome::WriterGone => true,
            crate::history::FlushWaitOutcome::Pending(_) => false,
        }
    }

    impl Drop for HistoryGuard {
        fn drop(&mut self) {
            dns_configure_history(0, 30, 0, 7);
            let _ = flush_history();
        }
    }

    #[test]
    fn history_records_listener_lookups_and_answers_through_the_ffi() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let history = HistoryGuard::enable();
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;

        let wire = query_listener(port, "history-ffi.localhost", 1).expect("response");
        assert_eq!(response_code(&wire), 0, "test setup must answer locally");
        assert!(flush_history());

        assert_eq!(history_log_names(), ["history-ffi.localhost"]);
        let status = history_query(r#"{"kind":"status"}"#);
        assert_eq!(status["status"], "ok", "{status}");
        assert_eq!(status["enabled"], true);
        assert!(history.dir.path().join("query-history.sqlite").exists());

        assert_eq!(dns_history_clear(), 1);
        assert!(history_log_names().is_empty());
    }

    /// The agent configures history at launch, before and without `dns_init`,
    /// so the Queries tab and Clear History work while protection is off.
    #[test]
    fn history_works_while_the_resolver_is_stopped() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let history = HistoryGuard::enable();
        let path = history.dir.path().join("query-history.sqlite");
        let stored = |needle: &str| {
            ["", "-wal", "-shm"].iter().any(|suffix| {
                std::fs::read(format!("{}{suffix}", path.display()))
                    .is_ok_and(|bytes| bytes.windows(needle.len()).any(|w| w == needle.as_bytes()))
            })
        };
        crate::history::record(crate::history::LookupEvent {
            ts: crate::history::unix_now(),
            name: "history-ffi-stopped.example".to_owned(),
            qtype: 1,
            rcode: 0,
            answers: 1,
            route: crate::history::Route::Cache,
            provider: String::new(),
            latency_us: 1000,
            block_rule: String::new(),
            block_category: String::new(),
        });
        assert!(flush_history());
        assert_eq!(history_log_names(), ["history-ffi-stopped.example"]);
        assert!(stored("history-ffi-stopped.example"));

        assert_eq!(dns_history_clear(), 1);
        assert!(!stored("history-ffi-stopped.example"));
        assert!(history_log_names().is_empty());

        assert_eq!(dns_configure_history(0, 30, 0, 7), 1);
        assert!(flush_history());
        assert!(path.exists(), "turning history off keeps the database");
        assert_eq!(history_query(r#"{"kind":"status"}"#)["status"], "disabled");

        assert_eq!(dns_history_clear(), 1);
        for suffix in ["", "-wal", "-shm"] {
            let file = format!("{}{suffix}", path.display());
            assert!(!std::path::Path::new(&file).exists(), "{file} still exists");
        }
        assert_eq!(history_query(r#"{"kind":"status"}"#)["status"], "disabled");
    }

    #[test]
    fn history_shutdown_commits_the_lookups_it_saw() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let _history = HistoryGuard::enable();
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;

        query_listener(port, "history-ffi-shutdown.localhost", 1).expect("response");
        assert_eq!(dns_shutdown(1), 1);

        assert_eq!(history_log_names(), ["history-ffi-shutdown.localhost"]);
    }

    #[test]
    fn history_configure_rejects_values_outside_the_allowed_choices() {
        for (retention, count, days) in [
            (8, 0, 7),
            (-30, 0, 7),
            (30, 50, 7),
            (30, -100, 7),
            (30, 0, 3),
            (7, 100, 14),
        ] {
            assert_eq!(
                dns_configure_history(1, retention, count, days),
                0,
                "retention {retention}, count {count}, days {days}"
            );
        }
    }

    #[test]
    fn history_query_reports_caller_errors_as_json() {
        let raw = unsafe { dns_history_query(std::ptr::null()) };
        assert!(!raw.is_null());
        let answer: serde_json::Value =
            serde_json::from_str(unsafe { CStr::from_ptr(raw) }.to_str().unwrap()).unwrap();
        unsafe { dns_history_free_json(raw) };
        assert_eq!(answer["status"], "error", "{answer}");
        assert_eq!(history_query(r#"{"kind":"nope"}"#)["status"], "error");
    }

    #[test]
    fn resolver_discovery_does_not_replay_cached_upstream_advertisements_on_the_wire() {
        use hickory_proto::op::{Message, Query, ResponseCode};
        use hickory_proto::rr::{rdata::SVCB, Name, Record};

        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        let domain = "_dns.resolver.arpa";
        let name = Name::from_str(domain).unwrap();
        let mut cached = Message::query();
        cached.add_query(Query::query(name.clone(), RecordType::SVCB));
        cached.add_answer(Record::from_rdata(
            name,
            300,
            RData::SVCB(SVCB::new(
                1,
                Name::from_str("dns.quad9.net.").unwrap(),
                vec![],
            )),
        ));
        let cache = get_state().unwrap().cache.clone();
        block_on(async move {
            assert!(
                cache
                    .insert(
                        crate::cache::CacheKey::from(domain, RecordType::SVCB),
                        crate::cache::CachedEntry::scaffold(cached, "Quad9".into()),
                        300,
                    )
                    .await
            );
        })
        .unwrap();

        let wire = query_listener(port, domain, 64).expect("local DDR response");
        let response = Message::from_vec(&wire).unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(
            response.answers.is_empty(),
            "cached upstream DDR must not reach the client"
        );
        assert_eq!(response.authorities.len(), 1);
        assert_eq!(response.authorities[0].record_type(), RecordType::SOA);
        assert_eq!(
            response.authorities[0].name,
            Name::from_str("resolver.arpa.").unwrap()
        );
    }

    /// A user forward zone must take precedence over built-in handling for the
    /// same suffix, so split DNS keeps working.
    #[test]
    fn forward_zone_takes_precedence_over_builtin_on_the_wire() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;

        let state = get_state().expect("state");
        assert!(state
            .policy
            .load()
            .zones
            .entry_for("host.corp.local")
            .is_none());

        let policy = CString::new(
            r#"{"overrides":[],
                "forwardZones":[{"domain":"corp.local","forwardIP":"127.0.0.2"}]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );

        // The route is installed ahead of the built-in `.local` handling.
        assert!(state
            .policy
            .load()
            .zones
            .entry_for("host.corp.local")
            .is_some());
    }

    #[test]
    fn outer_ffi_guard_converts_setup_panic_to_sentinel() {
        assert_eq!(catch_ffi_panic("test_guard", || panic!("setup panic")), 0);
    }

    #[test]
    fn ready_is_zero_before_init() {
        let _g = ffi_lock();
        // Clear state a previous lifecycle test may have left, so the
        // assertion holds in any test order.
        crate::state::clear_state();
        assert_eq!(dns_is_ready(), 0);
    }

    #[test]
    fn recursive_resolution_probe_is_false_before_init() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);

        assert_eq!(probe_direct_doh_in_process(), (false, false, false));
    }

    #[test]
    fn network_dns_probe_is_false_before_init() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);

        assert!(!probe_network_dns_in_process(&["192.168.1.1".to_string()]));
    }

    #[test]
    fn enable_forwarding_rejects_an_invalid_server_array() {
        let _g = ffi_lock();
        let server = CString::new("192.168.1.1").unwrap();
        let pointers = [server.as_ptr()];

        assert_eq!(unsafe { dns_enable_forwarding(std::ptr::null(), 1) }, 0);
        assert_eq!(unsafe { dns_enable_forwarding(pointers.as_ptr(), 0) }, 0);
        assert_eq!(unsafe { dns_enable_forwarding(pointers.as_ptr(), 65) }, 0);
    }

    #[test]
    fn proxy_probe_is_refused_only_when_bypass_is_not_requested() {
        let _g = ffi_lock();
        set_proxy_bypass_requested_for_test(true);
        assert!(!proxy_interception_ready());

        set_proxy_bypass_requested_for_test(false);
        assert!(proxy_interception_ready());

        set_proxy_bypass_requested_for_test(true);
    }

    #[test]
    fn dns_set_proxy_bypass_requested_round_trips() {
        let _g = ffi_lock();
        assert_eq!(dns_set_proxy_bypass_requested(1), 1);
        assert!(!proxy_interception_ready());
        assert_eq!(dns_set_proxy_bypass_requested(0), 1);
        assert!(proxy_interception_ready());

        assert_eq!(dns_set_proxy_bypass_requested(1), 1);
    }

    #[test]
    fn disable_forwarding_fails_without_state() {
        let _g = ffi_lock();
        crate::state::clear_state();
        assert_eq!(dns_disable_forwarding(), 0);
    }

    #[test]
    fn stale_forward_rebuild_after_disable_is_discarded() {
        let _g = ffi_lock();
        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        assert_eq!(enable_test_forwarding("127.0.0.1"), 1);
        let state = get_state().unwrap();
        let captured_generation = state.forward_generation.load(Ordering::Acquire);

        assert_eq!(dns_disable_forwarding(), 1);
        let rebuilt = ForwardResolver::new(&["127.0.0.1".into()]).unwrap();

        assert!(!publish_forward_rebuild_if_current(
            state.as_ref(),
            captured_generation,
            rebuilt
        ));
        assert!(state.forward.load().as_ref().is_none());
    }

    #[test]
    fn stale_forward_rebuild_after_replacement_is_discarded() {
        let _g = ffi_lock();
        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        assert_eq!(enable_test_forwarding("127.0.0.1"), 1);
        let state = get_state().unwrap();
        let captured_generation = state.forward_generation.load(Ordering::Acquire);

        assert_eq!(enable_test_forwarding("127.0.0.2"), 1);
        let rebuilt = ForwardResolver::new(&["127.0.0.1".into()]).unwrap();

        assert!(!publish_forward_rebuild_if_current(
            state.as_ref(),
            captured_generation,
            rebuilt
        ));
        assert_eq!(
            state.forward.load().as_ref().as_ref().unwrap().servers,
            vec!["127.0.0.2"]
        );
    }

    #[test]
    fn full_init_then_shutdown_does_not_panic() {
        let _g = ffi_lock();
        std::env::set_var("RUST_BACKTRACE", "1");
        let rc = dns_init(pick_test_port());
        assert_eq!(rc, 1, "dns_init returned 0 — check stderr");
        let _shutdown = InitGuard;
        assert_eq!(dns_is_ready(), 1);
    }

    /// Init, install session policy, shut down, reinit. Session-owned state
    /// must be rebuilt from scratch: a leak across sessions would let a stale
    /// override or zone survive a service bounce the user asked for.
    #[test]
    fn reinit_rebuilds_session_state_without_leaking_policy() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);

        assert_eq!(dns_init(pick_test_port()), 1);
        let policy = CString::new(
            r#"{"overrides":[{"domain":"leak.example","qtype":"A","value":"10.0.0.9"}],
                "forwardZones":[{"domain":"leak.local","forwardIP":"10.0.0.53"}]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );

        let first_state = get_state().expect("state after first init");
        assert!(first_state
            .policy
            .load()
            .overrides
            .get_exact("leak.example", hickory_proto::rr::RecordType::A)
            .is_some());

        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_is_ready(), 0);
        assert!(get_state().is_none());

        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        let second_state = get_state().expect("state after reinit");

        assert!(!std::sync::Arc::ptr_eq(&first_state, &second_state));

        let policy = second_state.policy.load();
        assert!(policy
            .overrides
            .get_exact("leak.example", hickory_proto::rr::RecordType::A)
            .is_none());
        assert!(policy.zones.entry_for("host.leak.local").is_none());
    }

    #[test]
    fn double_init_while_running_keeps_the_existing_session() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);

        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        let state = get_state().expect("state after init");

        // A duplicate init must not replace live state under running queries.
        assert_eq!(dns_init(pick_test_port()), 1);
        let after = get_state().expect("state after duplicate init");

        assert!(std::sync::Arc::ptr_eq(&state, &after));
    }

    #[test]
    fn repeated_shutdown_is_safe() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);

        assert_eq!(dns_init(pick_test_port()), 1);
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_is_ready(), 0);
    }

    /// The agent's fail-safe stop path calls `ResolverModule.stop()` directly,
    /// without disconnecting the control XPC link first. Shutdown must therefore
    /// drop the HMAC session itself, otherwise the key stays resident until the
    /// next `dns_init`.
    #[test]
    fn shutdown_clears_the_proxy_control_session() {
        let _g = ffi_lock();
        let _session = crate::proxy_control::test_lock();
        let _ = dns_shutdown(1);

        let id = [0x11u8; 16];
        let key = [0x22u8; 32];
        assert_eq!(
            unsafe { dns_configure_proxy_control(id.as_ptr(), 16, key.as_ptr(), 32) },
            1
        );
        assert!(crate::proxy_control::build_response(&[0u8; 32], b'u', true, b"q").is_some());

        assert_eq!(dns_shutdown(1), 1);

        assert!(
            crate::proxy_control::build_response(&[0u8; 32], b'u', true, b"q").is_none(),
            "shutdown must clear the control session"
        );
    }

    #[test]
    fn forced_shutdown_skips_cache_snapshot() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let temp = tempfile::TempDir::new().unwrap();
        let cache_path = temp.path().join("cache.json");
        let cache_path_c = CString::new(cache_path.to_string_lossy().as_bytes()).unwrap();
        unsafe { dns_set_cache_path(cache_path_c.as_ptr()) };
        assert_eq!(dns_init(pick_test_port()), 1);
        let attempts_before = SHUTDOWN_SNAPSHOT_ATTEMPTS.load(Ordering::Acquire);

        assert_eq!(dns_shutdown(1), 1);

        assert_eq!(
            SHUTDOWN_SNAPSHOT_ATTEMPTS.load(Ordering::Acquire),
            attempts_before
        );
        assert!(!cache_path.exists());
    }

    /// The periodic snapshot must never pin its caller indefinitely: a write
    /// that outlives the deadline is abandoned with a distinct return code
    /// instead of blocking until iteration, gzip and fsync finish.
    #[test]
    fn periodic_snapshot_abandons_the_wait_after_the_deadline() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        assert_eq!(dns_init(pick_test_port()), 1);
        let _init = InitGuard;

        let rc = snapshot_with_deadline(Duration::from_millis(10), async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            SnapshotAttempt::Ok(Ok(Some(1)))
        });

        assert_eq!(rc, SNAPSHOT_TIMED_OUT);
    }

    #[test]
    fn periodic_snapshot_within_the_deadline_reports_the_entry_count() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        assert_eq!(dns_init(pick_test_port()), 1);
        let _init = InitGuard;

        let rc = snapshot_with_deadline(Duration::from_secs(30), async {
            SnapshotAttempt::Ok(Ok(Some(7)))
        });

        assert_eq!(rc, 7);
    }

    /// Points the process-wide dump path at `path`. `dns_set_cache_path` copies
    /// the bytes out, so the `CString` only has to survive the call itself.
    fn use_test_cache_path(path: &std::path::Path) {
        let c = CString::new(path.to_string_lossy().as_bytes()).unwrap();
        unsafe { dns_set_cache_path(c.as_ptr()) };
    }

    fn positive_entry(name: &str) -> (crate::cache::CacheKey, crate::cache::CachedEntry) {
        let owner = hickory_proto::rr::Name::from_str(&format!("{name}.")).unwrap();
        let mut msg = hickory_proto::op::Message::query();
        msg.add_query(hickory_proto::op::Query::query(
            owner.clone(),
            RecordType::A,
        ));
        msg.add_answer(hickory_proto::rr::Record::from_rdata(
            owner,
            300,
            RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
        ));
        (
            crate::cache::CacheKey::from(name, RecordType::A),
            crate::cache::CachedEntry::scaffold(msg, "Cloudflare".into()),
        )
    }

    /// `dns_flush_cache` and `dns_notify_network_change` block on the runtime,
    /// so they can still be running after a shutdown/init pair. The work they
    /// finish afterwards belongs to the session that admitted it. Clearing the
    /// new cache or deleting the new dump would cost the user a warm cache for
    /// reasons that ended with the previous session.
    #[test]
    fn stale_session_work_leaves_the_new_cache_and_dump_alone() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        use_test_cache_path(&dump);

        assert_eq!(dns_init(pick_test_port()), 1);
        // Exactly what a long-running flush or network change captured before
        // the restart below.
        let (stale_generation, stale_state) = capture_session();
        let stale_state = stale_state.expect("state after the first init");

        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        let live = get_state().expect("state after the restart");

        let (key, entry) = positive_entry("survivor.example");
        let cache = live.cache.clone();
        let insert_key = key.clone();
        block_on(async move {
            cache.insert(insert_key, entry, 120).await;
            cache.flush_pending().await;
        })
        .expect("warm the new session's cache");
        std::fs::write(&dump, b"new session dump").unwrap();

        // The previous session's operation completes here.
        clear_live_cache_sync(&stale_state, "stale session");
        remove_cache_dump_for_session(stale_generation, "stale session");

        assert!(
            dump.exists(),
            "a stale session must not delete the dump the new session owns"
        );
        let cache = live.cache.clone();
        assert!(
            block_on(async move { cache.get(&key).await })
                .expect("cache lookup")
                .is_some(),
            "a stale session must not clear the new session's cache"
        );

        unsafe { dns_set_cache_path(std::ptr::null()) };
    }

    /// The stop-to-init window. Work goes stale without a restart, because the
    /// session that admitted it ended at `dns_shutdown`. A flush completing
    /// before the next `dns_init` must not delete the dump the shutdown snapshot
    /// just wrote, or the restart loses the warm cache.
    #[test]
    fn stale_session_work_cannot_delete_the_shutdown_dump() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        use_test_cache_path(&dump);

        assert_eq!(dns_init(pick_test_port()), 1);
        // Exactly what a long-running flush captured before the shutdown below.
        let (stale_generation, stale_state) = capture_session();
        let stale_state = stale_state.expect("state after the init");

        let (key, entry) = positive_entry("survivor.example");
        let cache = stale_state.cache.clone();
        block_on(async move {
            cache.insert(key, entry, 120).await;
            cache.flush_pending().await;
        })
        .expect("warm the cache the shutdown snapshot has to persist");

        assert_eq!(dns_shutdown(0), 1);
        assert!(
            dump.exists(),
            "the shutdown snapshot must have written a dump"
        );

        // The previous session's operation completes here, before any new init.
        remove_cache_dump_for_session(stale_generation, "stale session");

        assert!(
            dump.exists(),
            "work admitted before the shutdown must not delete the dump that shutdown wrote"
        );

        unsafe { dns_set_cache_path(std::ptr::null()) };
    }

    /// A stop can claim `Draining(G)` right after a network change was admitted
    /// against `Serving(G)`. The change's dump removal still belongs to G, so it
    /// must not delete the dump the stop writes, and the next start restores it.
    #[test]
    fn network_change_admitted_before_a_stop_keeps_the_shutdown_dump() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        let _clear_path = ClearCachePath;
        use_test_cache_path(&dump);
        assert_eq!(dns_init(pick_test_port()), 1);
        let state = get_state().expect("state after init");

        let (admitted_tx, admitted_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_admitted_tx, resume_admitted_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_NETWORK_CHANGE_AFTER_ADMISSION_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((admitted_tx, resume_admitted_rx));
        let (cleared_tx, cleared_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_cleared_tx, resume_cleared_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_NETWORK_CHANGE_AFTER_CACHE_CLEAR_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((cleared_tx, resume_cleared_rx));
        let (claimed_tx, claimed_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_stop_tx, resume_stop_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_SHUTDOWN_REQUESTED_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((claimed_tx, resume_stop_rx));

        let change = std::thread::spawn(|| dns_notify_network_change());
        admitted_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the network change must be admitted against the serving generation");
        let stop = std::thread::spawn(|| dns_shutdown_with_timeout(0, 5_000));
        claimed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the stop must claim Draining while the network change is admitted");
        let _ = resume_admitted_tx.send(());
        cleared_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the network change must clear the cache it captured");

        // Warmed after the network change cleared it, so the snapshot of the
        // stop holds an entry the next start has to restore.
        let (key, entry) = positive_entry("survivor.example");
        let cache = state.cache.clone();
        let inserted = key.clone();
        process_block_on(async move {
            cache.insert(inserted, entry, 120).await;
            cache.flush_pending().await;
        })
        .unwrap();
        drop(state);

        let _ = resume_stop_tx.send(());
        assert_eq!(stop.join().unwrap(), 1);
        assert!(dump.exists(), "the graceful stop must write a dump");
        let _ = resume_cleared_tx.send(());
        change.join().unwrap();
        assert!(
            dump.exists(),
            "a network change admitted before the stop deleted the dump the stop wrote"
        );

        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        let cache = get_state().expect("state after the restart").cache.clone();
        assert!(
            process_block_on(async move { cache.get(&key).await })
                .unwrap()
                .is_some(),
            "the next start must restore the dump the stop wrote"
        );
    }

    /// The generation check must not degrade into a permanent veto: a flush
    /// issued by the live session still has to make the dump disappear, or the
    /// next `dns_init` restores the entries the user just evicted.
    #[test]
    fn live_session_flush_still_removes_the_dump() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        use_test_cache_path(&dump);
        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        std::fs::write(&dump, b"live session dump").unwrap();

        dns_flush_cache();

        assert!(
            !dump.exists(),
            "an explicit flush must stay sticky across restarts"
        );
        unsafe { dns_set_cache_path(std::ptr::null()) };
    }

    /// Starts `dns_flush_cache` on its own thread and returns once it has
    /// captured the lifecycle, with the sender that lets it continue.
    fn flush_paused_after_capture() -> (std::thread::JoinHandle<()>, std::sync::mpsc::SyncSender<()>)
    {
        let (captured_tx, captured_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_FLUSH_AFTER_CAPTURE_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((captured_tx, resume_rx));
        let flush = std::thread::spawn(|| dns_flush_cache());
        captured_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the flush must capture the lifecycle");
        (flush, resume_tx)
    }

    /// Writes a dump holding `name` through a real session and stops it.
    fn stopped_with_dump_of(name: &str, dump: &std::path::Path) -> crate::cache::CacheKey {
        assert_eq!(dns_init(pick_test_port()), 1);
        let (key, entry) = positive_entry(name);
        let cache = get_state().expect("state after init").cache.clone();
        let inserted = key.clone();
        process_block_on(async move {
            cache.insert(inserted, entry, 120).await;
            cache.flush_pending().await;
        })
        .unwrap();
        assert_eq!(dns_shutdown(0), 1);
        let restored = DnsCache::new(1_048_576);
        let path = dump.to_path_buf();
        assert_eq!(
            process_block_on(async move {
                crate::cache_persist::restore_from_path(&restored, &path).await
            })
            .unwrap()
            .unwrap(),
            1,
            "the stop must leave a dump holding {name}"
        );
        key
    }

    fn live_cache_holds(key: &crate::cache::CacheKey) -> bool {
        let cache = get_state().expect("live state").cache.clone();
        let key = key.clone();
        process_block_on(async move { cache.get(&key).await })
            .unwrap()
            .is_some()
    }

    /// A flush that captured `Stopped` removes the dump before any `dns_init`
    /// can restore it. Otherwise a start racing the flush restores the evicted
    /// answers, the flush then sees the new session's token and keeps the
    /// dump, and the App is told the flush succeeded.
    #[test]
    fn flush_while_stopped_removes_the_dump_before_a_racing_start_restores_it() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        let _clear_path = ClearCachePath;
        use_test_cache_path(&dump);
        let key = stopped_with_dump_of("evicted-while-stopped.example", &dump);

        let (flush, resume_flush) = flush_paused_after_capture();
        let start = std::thread::spawn(|| dns_init(pick_test_port()));
        std::thread::sleep(Duration::from_millis(300));
        let start_waited = !start.is_finished();
        let _ = resume_flush.send(());
        flush.join().unwrap();
        assert_eq!(start.join().unwrap(), 1);
        let _shutdown = InitGuard;

        assert!(
            !dump.exists(),
            "the flush must remove the dump a racing start could restore"
        );
        assert!(
            !live_cache_holds(&key),
            "the start racing the flush restored an answer the user evicted"
        );
        assert!(
            start_waited,
            "dns_init must wait for the flush that captured Stopped"
        );
    }

    /// A flush that lands while a stop drains keeps the dump that stop wrote,
    /// and the next start restores it.
    #[test]
    fn flush_while_draining_keeps_the_dump_the_stop_wrote() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        let _clear_path = ClearCachePath;
        use_test_cache_path(&dump);
        assert_eq!(dns_init(pick_test_port()), 1);
        let (key, entry) = positive_entry("kept-while-draining.example");
        let cache = get_state().expect("state after init").cache.clone();
        let inserted = key.clone();
        process_block_on(async move {
            cache.insert(inserted, entry, 120).await;
            cache.flush_pending().await;
        })
        .unwrap();

        let rc = graceful_or_forced_stop_checking_at_publication(0, 5_000, || {
            assert!(
                dump.exists(),
                "the graceful stop must have written its dump"
            );
            assert_eq!(dns_lifecycle_state(), 2);
            dns_flush_cache();
        });
        assert_eq!(rc, 1);
        assert!(
            dump.exists(),
            "a flush that landed while Draining deleted the dump the stop wrote"
        );
        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        assert!(
            live_cache_holds(&key),
            "the next start must restore the dump the stop wrote"
        );
    }

    /// A flush that captured `Serving(G)` clears G's cache and removes the dump
    /// before a stop of G can snapshot or skip. A forced stop that claimed
    /// `Draining(G)` in between writes no dump, so a removal skipped on its
    /// token would leave the periodic dump, and the next start would restore
    /// the evicted answers.
    #[test]
    fn flush_while_serving_removes_the_dump_before_a_racing_stop() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        let _clear_path = ClearCachePath;
        use_test_cache_path(&dump);
        assert_eq!(dns_init(pick_test_port()), 1);
        let (key, entry) = positive_entry("evicted-while-serving.example");
        let cache = get_state().expect("state after init").cache.clone();
        let inserted = key.clone();
        process_block_on(async move {
            cache.insert(inserted, entry, 120).await;
            cache.flush_pending().await;
        })
        .unwrap();
        assert_eq!(
            dns_snapshot_cache(),
            1,
            "the periodic dump must hold the entry"
        );

        let (flush, resume_flush) = flush_paused_after_capture();
        let stop = std::thread::spawn(|| dns_shutdown_with_timeout(1, 5_000));
        std::thread::sleep(Duration::from_millis(300));
        let stop_waited = !stop.is_finished();
        let _ = resume_flush.send(());
        flush.join().unwrap();
        assert_eq!(stop.join().unwrap(), 1);

        assert!(
            !dump.exists(),
            "the flush must remove the periodic dump a forced stop leaves in place"
        );
        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;
        assert!(
            !live_cache_holds(&key),
            "the next start restored an answer the user evicted"
        );
        assert!(
            stop_waited,
            "a stop must wait for the flush that captured Serving"
        );
    }

    /// The host releases its own in-flight guard when the FFI call returns,
    /// which after a timeout is long before the abandoned write ends. A later
    /// tick must be refused instead of starting a second writer that races the
    /// first on the final rename.
    #[test]
    fn periodic_snapshot_reports_busy_while_a_writer_owns_the_flight() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        use_test_cache_path(&dump);
        assert_eq!(dns_init(pick_test_port()), 1);
        let _shutdown = InitGuard;

        let writer = SnapshotWriterGuard::try_acquire().expect("no writer may be active");

        assert_eq!(dns_snapshot_cache(), SNAPSHOT_BUSY);
        assert!(!dump.exists(), "the refused tick must not write a dump");
        assert_eq!(dns_snapshot_cache(), SNAPSHOT_BUSY);
        assert_eq!(dns_snapshot_cache(), SNAPSHOT_BUSY);

        drop(writer);

        assert!(
            dns_snapshot_cache() >= 0,
            "the next tick must run once ownership is released"
        );
        assert!(dump.exists());

        unsafe { dns_set_cache_path(std::ptr::null()) };
    }

    /// Ownership has to survive the deadline. The timeout only ends the wait,
    /// and releasing ownership on return would let a second writer start.
    #[test]
    fn snapshot_ownership_outlives_an_abandoned_deadline() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        assert_eq!(dns_init(pick_test_port()), 1);
        let _init = InitGuard;

        let writer = SnapshotWriterGuard::try_acquire().expect("no writer may be active");
        let (release, parked) = std::sync::mpsc::channel::<()>();

        let rc = snapshot_with_deadline(Duration::from_millis(10), async move {
            tokio::task::spawn_blocking(move || {
                let _writer = writer;
                let _ = parked.recv();
                Ok::<Option<usize>, std::io::Error>(Some(1))
            })
            .await
        });

        assert_eq!(rc, SNAPSHOT_TIMED_OUT);
        assert!(
            SnapshotWriterGuard::try_acquire().is_none(),
            "an abandoned writer must keep the single flight"
        );

        release.send(()).expect("the writer must still be parked");
        let mut regained = None;
        for _ in 0..200 {
            regained = SnapshotWriterGuard::try_acquire();
            if regained.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            regained.is_some(),
            "ownership must return once the blocking write finishes"
        );
    }

    /// Shutdown shares the single flight with the periodic tick: starting its
    /// own writer while one is still running would recreate the same-epoch
    /// rename race the flight exists to prevent.
    #[test]
    fn shutdown_snapshot_skips_while_a_writer_owns_the_flight() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        use_test_cache_path(&dump);
        assert_eq!(dns_init(pick_test_port()), 1);

        let writer = SnapshotWriterGuard::try_acquire().expect("no writer may be active");
        let attempts_before = SHUTDOWN_SNAPSHOT_ATTEMPTS.load(Ordering::Acquire);

        assert_eq!(dns_shutdown(0), 1);

        assert_eq!(
            SHUTDOWN_SNAPSHOT_ATTEMPTS.load(Ordering::Acquire),
            attempts_before,
            "shutdown must not start a writer next to the running one"
        );
        assert!(!dump.exists());

        drop(writer);
        unsafe { dns_set_cache_path(std::ptr::null()) };
    }

    /// Two snapshots inside the same epoch must not share a temp file: the
    /// temp is opened truncating, so a shared name lets one attempt overwrite
    /// the bytes the other is about to publish.
    #[tokio::test]
    async fn concurrent_same_epoch_snapshots_use_distinct_temp_paths() {
        let temp = tempfile::TempDir::new().unwrap();
        let path = temp.path().join("cache.dump");
        let cache = Arc::new(DnsCache::new(1_048_576));
        let name = hickory_proto::rr::Name::from_str("example.com.").unwrap();
        let mut msg = hickory_proto::op::Message::query();
        msg.add_query(hickory_proto::op::Query::query(name.clone(), RecordType::A));
        msg.add_answer(hickory_proto::rr::Record::from_rdata(
            name,
            300,
            RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
        ));
        cache
            .insert(
                crate::cache::CacheKey::from("example.com", RecordType::A),
                crate::cache::CachedEntry::scaffold(msg, "Cloudflare".into()),
                120,
            )
            .await;
        cache.flush_pending().await;

        let tmp_extension = "dump.race.tmp";
        SNAPSHOT_TMP_NAMES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();

        let results = {
            // The epoch must not move mid-test: a concurrent init, shutdown or
            // flush would legitimately reject both attempts as stale.
            let _guard = ffi_lock();
            let epoch = CACHE_SNAPSHOT_EPOCH.load(Ordering::Acquire);
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let cache = cache.clone();
                    let path = path.clone();
                    let barrier = barrier.clone();
                    std::thread::spawn(move || {
                        barrier.wait();
                        snapshot_cache_blocking(cache, path, tmp_extension.into(), epoch)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("snapshot thread"))
                .collect::<Vec<_>>()
        };

        for result in &results {
            assert!(
                matches!(result, Ok(Some(1))),
                "both same-epoch attempts must publish one entry"
            );
        }

        let names: Vec<String> = SNAPSHOT_TMP_NAMES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|recorded| recorded.starts_with(tmp_extension))
            .cloned()
            .collect();
        assert_eq!(names.len(), 2, "both attempts must derive a temp name");
        assert_ne!(
            names[0], names[1],
            "same-epoch attempts must not share a temp path"
        );
        for name in &names {
            assert!(
                !path.with_extension(name).exists(),
                "temp file {} left behind",
                name
            );
        }

        let restored = DnsCache::new(1_048_576);
        assert_eq!(
            crate::cache_persist::restore_from_path(&restored, &path)
                .await
                .unwrap(),
            1,
            "the published dump must still be readable"
        );
    }

    #[test]
    fn dns_flush_cache_invalidates_snapshot_epoch() {
        let _g = ffi_lock();
        crate::state::clear_state();
        let before = CACHE_SNAPSHOT_EPOCH.load(Ordering::Acquire);

        dns_flush_cache();

        assert!(CACHE_SNAPSHOT_EPOCH.load(Ordering::Acquire) > before);
    }

    #[test]
    fn dns_notify_network_change_rebuilds_provider_conns() {
        let _g = ffi_lock();
        crate::state::clear_state();
        let rc = dns_init(pick_test_port());
        assert_eq!(rc, 1, "dns_init returned 0 — check stderr");
        let _shutdown = InitGuard;

        let before: Vec<u64> = crate::state::get_state()
            .expect("state initialized")
            .pool
            .all()
            .iter()
            .flat_map(|p| p.conns.iter().map(|c| c.generation()))
            .collect();
        assert!(!before.is_empty(), "provider pool should have connections");

        dns_notify_network_change();

        let after: Vec<u64> = crate::state::get_state()
            .expect("state still initialized")
            .pool
            .all()
            .iter()
            .flat_map(|p| p.conns.iter().map(|c| c.generation()))
            .collect();
        assert_eq!(after.len(), before.len());
        assert!(
            after
                .iter()
                .zip(before.iter())
                .all(|(after, before)| after > before),
            "network change must rebuild every provider connection"
        );
    }

    #[test]
    fn dns_force_blocklist_update_status_errors_without_configure() {
        let _g = ffi_lock();
        let _ = dns_shutdown(1);
        blocklist_scheduler::stop();

        assert_eq!(dns_force_blocklist_update_for_session(0), -1);
    }

    #[test]
    fn dns_set_resolver_options_accepts_valid_provider_list() {
        let _g = ffi_lock();
        crate::state::clear_state();
        crate::config::set(crate::config::ResolverOptions::default());
        let providers = CString::new("cloudflare,google,quad9").unwrap();

        let rc = unsafe { dns_set_resolver_options(1, 0, 0, 0, 1, 1, 1, providers.as_ptr(), 1, 1) };

        assert_eq!(rc, 1);
        assert_eq!(
            crate::config::current().doh_providers,
            crate::config::default_provider_ids()
        );
    }

    #[test]
    fn dns_set_resolver_options_rejects_null_provider_pointer() {
        let _g = ffi_lock();
        let rc = unsafe { dns_set_resolver_options(1, 0, 0, 0, 1, 1, 1, std::ptr::null(), 1, 1) };
        assert_eq!(rc, 0);
    }

    #[test]
    fn dns_set_resolver_options_rejects_empty_provider_string() {
        let _g = ffi_lock();
        let providers = CString::new("").unwrap();
        let rc = unsafe { dns_set_resolver_options(1, 0, 0, 0, 1, 1, 1, providers.as_ptr(), 1, 1) };
        assert_eq!(rc, 0);
    }

    #[test]
    fn dns_set_resolver_options_rejects_unknown_provider_without_mutation() {
        let _g = ffi_lock();
        crate::state::clear_state();
        let before = crate::config::ResolverOptions {
            log_queries: true,
            ..Default::default()
        };
        crate::config::set(before.clone());
        let providers = CString::new("cloudflare,unknown").unwrap();

        let rc = unsafe { dns_set_resolver_options(1, 0, 0, 0, 1, 1, 1, providers.as_ptr(), 1, 1) };

        assert_eq!(rc, 0);
        assert_eq!(crate::config::current().log_queries, before.log_queries);
        assert_eq!(crate::config::current().doh_providers, before.doh_providers);
    }

    #[test]
    fn dns_set_resolver_options_rejects_invalid_dispatch_mode() {
        let _g = ffi_lock();
        let providers = CString::new("cloudflare").unwrap();
        let rc =
            unsafe { dns_set_resolver_options(1, 0, 0, 0, 1, 1, 1, providers.as_ptr(), 99, 1) };
        assert_eq!(rc, 0);
    }

    #[test]
    fn dns_set_resolver_options_rejects_provider_list_change_while_initialized() {
        let _g = ffi_lock();
        crate::state::clear_state();
        crate::config::set(crate::config::ResolverOptions::default());

        assert_eq!(
            dns_init(pick_test_port()),
            1,
            "dns_init returned 0 — check stderr"
        );
        let _shutdown = InitGuard;
        let before_ids = crate::config::current().doh_providers.clone();

        let providers = CString::new("cloudflare").unwrap();
        let rc = unsafe { dns_set_resolver_options(1, 0, 0, 0, 1, 1, 1, providers.as_ptr(), 1, 1) };

        assert_eq!(rc, 0);
        assert_eq!(crate::config::current().doh_providers, before_ids);
    }

    #[test]
    fn dns_set_resolver_options_dnssec_toggle_signals_rebuild_and_flush() {
        let _g = ffi_lock();
        crate::state::clear_state();
        let prev = crate::config::ResolverOptions {
            dnssec: true,
            ..Default::default()
        };
        crate::config::set(prev.clone());
        let providers = CString::new("cloudflare,google,quad9").unwrap();

        let rc = unsafe { dns_set_resolver_options(0, 0, 0, 0, 1, 1, 1, providers.as_ptr(), 1, 1) };

        assert_eq!(rc, 1);
        let new = crate::config::current();
        assert!(!new.dnssec);
        assert!(needs_provider_rebuild(&prev, &new));
        assert!(needs_cache_flush(&prev, &new));
    }

    #[test]
    fn dns_stats_snapshot_returns_zero_on_null_out() {
        let rc = unsafe { dns_stats_snapshot(std::ptr::null_mut()) };
        assert_eq!(rc, 0, "null out pointer must yield 0, not a write");
    }

    #[test]
    fn dns_stats_snapshot_reports_counter_movement_without_init() {
        // The counters are process statics, so the export answers with the
        // resolver stopped. That is what lets `getRuntimeState` report totals
        // after a service stop.
        let mut before = crate::stats::StatsSnapshot::default();
        assert_eq!(unsafe { dns_stats_snapshot(&mut before) }, 1);
        crate::stats::add(&crate::stats::counters().blocked, 3);
        let mut after = crate::stats::StatsSnapshot::default();
        assert_eq!(unsafe { dns_stats_snapshot(&mut after) }, 1);

        assert_eq!(after.blocked - before.blocked, 3);
    }

    #[test]
    fn parse_override_caa_round_trip() {
        let (rt, rd) = parse_override("CAA", "0 issue letsencrypt.org").unwrap();
        assert_eq!(rt, RecordType::CAA);
        if let RData::CAA(_) = rd {
            // Fields are platform-specific, so only the variant is asserted.
        } else {
            panic!("expected CAA rdata");
        }
    }

    #[test]
    fn parse_override_rejects_srv_qtype() {
        // Owner labels reject `_`, so SRV is unreachable by design. The
        // generic zonefile fallback must not resurrect it.
        assert!(parse_override("SRV", "10 60 5060 sip.example.com.").is_err());
        assert!(parse_override("SRV", "10 60 sip.example").is_err());
    }

    #[test]
    fn parse_override_caa_rejects_malformed() {
        assert!(parse_override("CAA", "issue").is_err());
        assert!(parse_override("CAA", "256 issue example.com").is_err());
    }

    #[test]
    fn parse_override_https_round_trip() {
        let (rt, rd) = parse_override("HTTPS", "1 . alpn=h2,h3").unwrap();
        assert_eq!(rt, RecordType::HTTPS);
        assert!(matches!(rd, RData::HTTPS(_)));
    }

    #[test]
    fn parse_override_svcb_round_trip() {
        let (rt, rd) = parse_override("SVCB", "1 svc.example.com. alpn=h2").unwrap();
        assert_eq!(rt, RecordType::SVCB);
        assert!(matches!(rd, RData::SVCB(_)));
    }

    #[test]
    fn parse_override_tlsa_round_trip() {
        // 3 1 1 <hex sha256>: DANE-EE, SPKI, SHA-256.
        let (rt, rd) = parse_override(
            "TLSA",
            "3 1 1 abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        )
        .unwrap();
        assert_eq!(rt, RecordType::TLSA);
        assert!(matches!(rd, RData::TLSA(_)));
    }

    #[test]
    fn parse_override_naptr_round_trip() {
        let (rt, rd) = parse_override(
            "NAPTR",
            r#"100 50 "s" "z3950+I2L+I2C" "" _z3950._tcp.gatech.edu."#,
        )
        .unwrap();
        assert_eq!(rt, RecordType::NAPTR);
        assert!(matches!(rd, RData::NAPTR(_)));
    }

    #[test]
    fn parse_override_unknown_qtype_returns_err() {
        assert!(parse_override("NOTAREALTYPE", "anything").is_err());
    }

    /// Generates an ephemeral localhost certificate (PEM) and server TLS config
    /// (ALPN h2) for local DoH integration tests.
    fn local_doh_pem_and_server_tls() -> (String, Arc<rustls::ServerConfig>) {
        use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(
            directory.path().join("openssl.cnf"),
            "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n\
             [dn]\nCN=localhost\n\
             [ext]\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n\
             basicConstraints=critical,CA:FALSE\n\
             keyUsage=digitalSignature,keyEncipherment\n\
             extendedKeyUsage=serverAuth\n",
        )
        .unwrap();
        for args in [
            vec![
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-config",
                "openssl.cnf",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem",
            ],
            vec![
                "x509", "-in", "cert.pem", "-out", "cert.der", "-outform", "DER",
            ],
            vec![
                "pkcs8", "-topk8", "-nocrypt", "-in", "key.pem", "-out", "key.der", "-outform",
                "DER",
            ],
        ] {
            let output = std::process::Command::new("openssl")
                .args(args)
                .current_dir(directory.path())
                .output()
                .expect("openssl required for local DoH test");
            assert!(
                output.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        let ca_pem = std::fs::read_to_string(directory.path().join("cert.pem")).unwrap();
        let cert_der =
            CertificateDer::from(std::fs::read(directory.path().join("cert.der")).unwrap());
        let key_der =
            PrivatePkcs8KeyDer::from(std::fs::read(directory.path().join("key.der")).unwrap());
        let crypto = Arc::new(rustls::crypto::ring::default_provider());
        let mut server = rustls::ServerConfig::builder_with_provider(crypto)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der.into())
            .unwrap();
        server.alpn_protocols = vec![b"h2".to_vec()];
        (ca_pem, Arc::new(server))
    }

    struct LocalDohOverrideGuard;
    impl Drop for LocalDohOverrideGuard {
        fn drop(&mut self) {
            providers::clear_local_doh_upstream();
        }
    }

    struct BlocklistBaseUrlGuard;
    impl Drop for BlocklistBaseUrlGuard {
        fn drop(&mut self) {
            blocklist_scheduler::sources::set_base_url_override(None);
        }
    }

    struct TestHookResetGuard;
    impl Drop for TestHookResetGuard {
        fn drop(&mut self) {
            set_shutdown_deadline_ms(0);
            set_init_restore_delay_ms(0);
            history::set_flush_delay_ms(0);
            forward::set_test_probe_port(0);
            providers::set_skip_init_warmup_for_test(false);
            query::set_recursive_probe_entered_signal(None);
            *DRAIN_WAKE_HOOK.lock().unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_SNAPSHOT_BEFORE_WRITE_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_POLICY_BEFORE_DECODE_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_POLICY_BEFORE_PUBLISH_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_EPHEMERAL_BEFORE_DECODE_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_EPHEMERAL_BEFORE_PUBLISH_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_NETWORK_CHANGE_AFTER_ADMISSION_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_NETWORK_CHANGE_AFTER_CACHE_CLEAR_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_NETWORK_CHANGE_BEFORE_LOCK_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_FLUSH_BEFORE_REBUILD_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_FLUSH_AFTER_CAPTURE_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_SHUTDOWN_REQUESTED_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_SHUTDOWN_BEFORE_PUBLISH_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
            *TEST_PUBLICATION_PAUSE
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
        }
    }

    #[test]
    fn failed_bind_recovers_to_stopped_and_retry_succeeds() {
        let _g = ffi_lock();
        assert_eq!(dns_shutdown(1), 1);

        let blocker = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = blocker.local_addr().unwrap().port();
        assert_eq!(dns_init(port), 0);
        assert_eq!(dns_lifecycle_state(), 0);
        assert_eq!(dns_current_session_generation(), 0);
        assert_eq!(dns_bound_port(), 0);

        drop(blocker);
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        assert_eq!(dns_lifecycle_state(), 1);
        assert_eq!(dns_bound_port(), port);
        assert!(dns_current_session_generation() > 0);
    }

    /// Gate 5: every TLS/HTTP2 connection the resolver opened to the DoH
    /// peer is closed in this process at the moment `Stopped (0)` is
    /// published, not some time after it.
    #[test]
    fn doh_peer_observes_tls_h2_close_before_stopped() {
        use bytes::Bytes;
        use hickory_proto::op::{Message, OpCode};
        use hickory_proto::rr::Record;

        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        let _doh_guard = LocalDohOverrideGuard;
        assert_eq!(dns_shutdown(1), 1);

        let (ca_pem, server_tls) = local_doh_pem_and_server_tls();
        // Client address of every connection the peer accepted.
        let accepted = Arc::new(Mutex::new(Vec::<std::net::SocketAddr>::new()));

        let accepted_srv = accepted.clone();
        let (addr, server_handle) = runtime::process_block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, peer)) = listener.accept().await else {
                        break;
                    };
                    accepted_srv.lock().unwrap().push(peer);
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let Ok(mut conn) = h2::server::handshake(tls).await else {
                            return;
                        };
                        while let Some(req) = conn.accept().await {
                            let Ok((request, mut respond)) = req else {
                                break;
                            };
                            tokio::spawn(async move {
                                let mut body = request.into_body();
                                let mut wire = Vec::new();
                                while let Some(Ok(chunk)) = body.data().await {
                                    wire.extend_from_slice(&chunk);
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                }
                                let Ok(query) = Message::from_vec(&wire) else {
                                    return;
                                };
                                let mut reply = Message::response(query.metadata.id, OpCode::Query);
                                let q = query.queries[0].clone();
                                reply.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    60,
                                    RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                                ));
                                reply.queries.push(q);
                                let resp_wire = reply.to_vec().unwrap();
                                let headers = http::Response::builder()
                                    .header("content-type", "application/dns-message")
                                    .header("content-length", resp_wire.len())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut send) = respond.send_response(headers, false) {
                                    let _ = send.send_data(Bytes::from(resp_wire), true);
                                }
                            });
                        }
                    });
                }
            });
            (addr, handle)
        })
        .unwrap();

        let url = format!("https://127.0.0.1:{}/dns-query", addr.port());
        providers::set_local_doh_upstream(&url, &ca_pem).unwrap();

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let weak_state = Arc::downgrade(&get_state().expect("live state"));
        let weak_scope = Arc::downgrade(&runtime::active_scope().expect("live scope"));

        let wire = query_listener(port, "close-check.macdns-test.com", 1).expect("DoH answer");
        assert_eq!(response_code(&wire), 0);
        let accepted_before = accepted.lock().unwrap().clone();
        let open_before = open_client_sockets_to(addr, &accepted_before);
        assert!(
            open_before
                .iter()
                .any(|(_, local)| accepted_before.contains(local)),
            "the answered query must leave open a DoH connection the peer accepted: \
             {open_before:?} (peer accepted {accepted_before:?})"
        );

        let rc = stop_checking_at_publication(5_000, || {
            let accepted = accepted.lock().unwrap().clone();
            let open = open_client_sockets_to(addr, &accepted);
            assert!(
                open.is_empty(),
                "DoH sockets still open at Stopped (0): {open:?} (peer accepted {accepted:?})"
            );
            assert!(
                weak_state.upgrade().is_none(),
                "ModuleState and ProviderPool must be dropped before Stopped (0)"
            );
            assert!(
                weak_scope.upgrade().is_none(),
                "SessionScope and all H2 driver tasks must be dropped before Stopped (0)"
            );
        });
        assert_eq!(rc, 1);
        assert_eq!(dns_lifecycle_state(), 0);
        server_handle.abort();
    }

    /// Tags `fd` with a receive buffer size no other socket in the process
    /// uses and returns the size the kernel kept, so a later check can tell
    /// this socket from another one that reused its descriptor number.
    fn tag_socket(fd: std::os::fd::RawFd) -> i32 {
        let requested: i32 = 77_777;
        // SAFETY: `fd` is open, and the option value is a live `c_int`.
        let rc = unsafe {
            sys::setsockopt(
                fd,
                sys::SOL_SOCKET,
                sys::SO_RCVBUF,
                (&requested as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            )
        };
        assert_eq!(
            rc,
            0,
            "tag the probe socket: {}",
            std::io::Error::last_os_error()
        );
        socket_rcvbuf(fd).expect("read the tag back from the probe socket")
    }

    /// The receive buffer size of the socket open at `fd`, or `None` when no
    /// socket is open there.
    fn socket_rcvbuf(fd: std::os::fd::RawFd) -> Option<i32> {
        let mut value: i32 = 0;
        let mut len = std::mem::size_of::<i32>() as u32;
        // SAFETY: `value` and `len` outlive the call and `len` holds its size.
        let rc = unsafe {
            sys::getsockopt(
                fd,
                sys::SOL_SOCKET,
                sys::SO_RCVBUF,
                (&mut value as *mut i32).cast(),
                &mut len,
            )
        };
        (rc == 0).then_some(value)
    }

    /// The Darwin socket calls the probe socket check needs. The crate does
    /// not depend on `libc`, and libSystem always links them.
    mod sys {
        pub const SOL_SOCKET: i32 = 0xffff;
        pub const SO_RCVBUF: i32 = 0x1002;
        extern "C" {
            pub fn setsockopt(
                fd: i32,
                level: i32,
                name: i32,
                value: *const std::ffi::c_void,
                len: u32,
            ) -> i32;
            pub fn getsockopt(
                fd: i32,
                level: i32,
                name: i32,
                value: *mut std::ffi::c_void,
                len: *mut u32,
            ) -> i32;
            pub fn getsockname(fd: i32, addr: *mut std::ffi::c_void, len: *mut u32) -> i32;
            pub fn getpeername(fd: i32, addr: *mut std::ffi::c_void, len: *mut u32) -> i32;
            pub fn getdtablesize() -> i32;
        }
    }

    type SockAddrCall = unsafe extern "C" fn(i32, *mut std::ffi::c_void, *mut u32) -> i32;

    /// The address `call` (`getsockname` or `getpeername`) reports for `fd`,
    /// with an IPv4-mapped IPv6 address read as IPv4, or `None` when `fd` is
    /// not an open IPv4 or IPv6 socket or the call fails.
    fn socket_addr_of(fd: i32, call: SockAddrCall) -> Option<std::net::SocketAddr> {
        const AF_INET: u8 = 2;
        const AF_INET6: u8 = 30;
        let mut buf = [0u8; 128];
        let mut len = buf.len() as u32;
        // SAFETY: `buf` and `len` outlive the call and `len` holds its size.
        let rc = unsafe { call(fd, buf.as_mut_ptr().cast(), &mut len) };
        if rc != 0 {
            return None;
        }
        // Darwin `sockaddr_in`: sin_len, sin_family, sin_port (BE), sin_addr.
        // `sockaddr_in6`: sin6_len, sin6_family, sin6_port (BE), sin6_flowinfo,
        // sin6_addr.
        let port = u16::from_be_bytes([buf[2], buf[3]]);
        match buf[1] {
            AF_INET if len >= 8 => Some(std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]),
                port,
            ))),
            AF_INET6 if len >= 24 => {
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[8..24]);
                let ip = std::net::Ipv6Addr::from(octets);
                let ip = ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4);
                Some(std::net::SocketAddr::new(ip, port))
            }
            _ => None,
        }
    }

    /// Whether a socket whose local address is `local` holds `endpoint`: the
    /// same port, on the same address or on the wildcard one.
    fn holds_endpoint(local: std::net::SocketAddr, endpoint: std::net::SocketAddr) -> bool {
        local.port() == endpoint.port()
            && (local.ip() == endpoint.ip() || local.ip().is_unspecified())
    }

    /// Every descriptor this process has open whose local address holds one
    /// of `endpoints`, as (fd, local address). The local address outlives the
    /// connection: a socket shut down for writing whose peer has closed still
    /// reports it through `getsockname`, while Darwin `getpeername` fails on it
    /// with `EINVAL`. So a test server records the client endpoint of every
    /// connection it accepts, and this finds those clients whatever their
    /// connection state.
    fn open_sockets_holding(
        endpoints: &[std::net::SocketAddr],
    ) -> Vec<(i32, std::net::SocketAddr)> {
        // SAFETY: no arguments, no side effects.
        let table = unsafe { sys::getdtablesize() }.clamp(0, 65_536);
        (0..table)
            .filter_map(|fd| socket_addr_of(fd, sys::getsockname).map(|local| (fd, local)))
            .filter(|&(_, local)| endpoints.iter().any(|&e| holds_endpoint(local, e)))
            .collect()
    }

    /// Every client socket this process still has open towards a test server
    /// at `server`, as (fd, local address): the ones whose local address is a
    /// client endpoint the server accepted (`accepted`), in any connection
    /// state, and the ones still connected to `server`, which covers a
    /// connection the server has not accepted yet. It reads the descriptor
    /// table, so a socket counts as closed only once the process has really
    /// closed it. Sockets the server accepted have `server` as their local
    /// address and never match.
    fn open_client_sockets_to(
        server: std::net::SocketAddr,
        accepted: &[std::net::SocketAddr],
    ) -> Vec<(i32, std::net::SocketAddr)> {
        let mut open = open_sockets_holding(accepted);
        // SAFETY: no arguments, no side effects.
        let table = unsafe { sys::getdtablesize() }.clamp(0, 65_536);
        for fd in 0..table {
            if open.iter().any(|&(open_fd, _)| open_fd == fd) {
                continue;
            }
            if socket_addr_of(fd, sys::getpeername) == Some(server) {
                if let Some(local) = socket_addr_of(fd, sys::getsockname) {
                    open.push((fd, local));
                }
            }
        }
        open
    }

    /// Every descriptor in this process whose receive buffer size is one of
    /// `tags`. Finds a tagged socket under any descriptor number, a duplicate
    /// included.
    fn open_sockets_tagged(tags: &[i32]) -> Vec<i32> {
        // SAFETY: no arguments, no side effects.
        let table = unsafe { sys::getdtablesize() }.clamp(0, 65_536);
        (0..table)
            .filter(|&fd| socket_rcvbuf(fd).is_some_and(|size| tags.contains(&size)))
            .collect()
    }

    /// The detector control: a client descriptor kept open after its peer
    /// closed and after `shutdown(SHUT_WR)` is still reported, and is no
    /// longer reported once the process closes it.
    #[test]
    fn socket_scan_reports_a_disconnected_client_descriptor_still_open() {
        use std::io::Read;
        use std::os::fd::AsRawFd;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let mut client = std::net::TcpStream::connect(server).unwrap();
        let (accepted, endpoint) = listener.accept().unwrap();
        assert_eq!(endpoint, client.local_addr().unwrap());
        drop(accepted);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut buf = [0u8; 16];
        assert_eq!(
            client.read(&mut buf).unwrap(),
            0,
            "the client must see the peer close"
        );
        client.shutdown(std::net::Shutdown::Write).unwrap();
        let fd = client.as_raw_fd();
        // Give the FIN exchange time to finish, so the descriptor is fully
        // disconnected rather than half-open.
        std::thread::sleep(Duration::from_millis(100));

        let open = open_client_sockets_to(server, &[endpoint]);
        assert!(
            open.iter().any(|&(open_fd, _)| open_fd == fd),
            "the scan missed disconnected client fd {fd} ({endpoint}): {open:?}"
        );

        drop(client);
        let open = open_client_sockets_to(server, &[endpoint]);
        assert!(
            open.iter().all(|&(open_fd, _)| open_fd != fd),
            "the scan reported fd {fd} after the process closed it: {open:?}"
        );
    }

    /// Starts a stop on its own thread and runs `at_publication` on this one
    /// while the thread about to publish `Stopped` for the draining
    /// generation is held there, whether that is the stop itself or a
    /// finalizer it handed off to. Whatever `at_publication` sees is the
    /// state at the moment `Stopped` is published. Returns the stop's result.
    fn stop_checking_at_publication(timeout_ms: u64, at_publication: impl FnOnce()) -> c_int {
        graceful_or_forced_stop_checking_at_publication(1, timeout_ms, at_publication)
    }

    /// `stop_checking_at_publication` for a stop that writes its snapshot
    /// unless `skip_snapshot` is set.
    fn graceful_or_forced_stop_checking_at_publication(
        skip_snapshot: c_int,
        timeout_ms: u64,
        at_publication: impl FnOnce(),
    ) -> c_int {
        struct Resume(std::sync::mpsc::SyncSender<()>);
        impl Drop for Resume {
            fn drop(&mut self) {
                let _ = self.0.try_send(());
            }
        }
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_SHUTDOWN_BEFORE_PUBLISH_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));
        // Releases the publisher even if `at_publication` panics.
        let resume = Resume(resume_tx);
        let stop = std::thread::spawn(move || dns_shutdown_with_timeout(skip_snapshot, timeout_ms));
        entered_rx
            .recv_timeout(Duration::from_millis(timeout_ms) + Duration::from_secs(10))
            .expect("the stop must reach Stopped publication");
        at_publication();
        drop(resume);
        stop.join().unwrap()
    }

    /// Gate 5: a stop with an ICMP probe in flight closes the probe socket,
    /// which the `surge_ping` receiver task holds a clone of, and the
    /// session's IPv6 ICMP socket, by the moment `Stopped (0)` is published.
    /// Dropping the client only asks that task to stop, so the client going
    /// away proves nothing about the socket. Each socket is tagged and the
    /// whole descriptor table is searched for the tag, so a duplicate under
    /// another descriptor number cannot hide it.
    #[test]
    fn surge_ping_client_is_dropped_before_stopped() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);

        let (pending_tx, pending_rx) = std::sync::mpsc::sync_channel(1);
        let (done_tx, done_rx) = std::sync::mpsc::sync_channel(1);
        let _ping_task = runtime::spawn(async move {
            // TEST-NET-1 never answers, so the ping stays pending for its
            // whole timeout unless the stop ends it.
            let rtt = probe::active_ping_for_test(
                IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                pending_tx,
            )
            .await;
            let _ = done_tx.send(rtt);
        })
        .expect("spawn active surge-ping task on session runtime");

        let pending = pending_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the probe task must start its ping")
            .expect("surge-ping v4 ICMP client must initialize on macOS");
        assert!(
            pending.client.upgrade().is_some(),
            "surge-ping client must be alive while its ping is pending"
        );
        let mut tags = vec![tag_socket(pending.socket_fd)];
        tags.extend(pending.v6_socket_fd.map(tag_socket));
        let tagged_before = open_sockets_tagged(&tags);
        assert!(
            tagged_before.contains(&pending.socket_fd),
            "the scan must find the tagged receiver socket (fd {}): {tagged_before:?}",
            pending.socket_fd
        );
        if let Some(v6_fd) = pending.v6_socket_fd {
            assert!(
                tagged_before.contains(&v6_fd),
                "the scan must find the tagged IPv6 ICMP socket (fd {v6_fd}): {tagged_before:?}"
            );
        }
        assert!(
            done_rx.try_recv().is_err(),
            "the ping must still be pending when the stop starts"
        );

        let rc = stop_checking_at_publication(5_000, || {
            assert!(
                pending.client.upgrade().is_none(),
                "surge-ping ICMP client must be dropped before Stopped (0)"
            );
            let tagged = open_sockets_tagged(&tags);
            assert!(
                tagged.is_empty(),
                "surge-ping ICMP sockets still open at Stopped (0): fds {tagged:?} \
                 (receiver fd {}, IPv6 fd {:?})",
                pending.socket_fd,
                pending.v6_socket_fd
            );
        });
        assert_eq!(rc, 1);
        assert_eq!(dns_lifecycle_state(), 0);
    }

    /// Gate 5: a stop during a blocklist refresh closes every HTTP connection
    /// the downloader has open, all `MAX_CONCURRENT` of them, in this process
    /// by the moment `Stopped (0)` is published.
    #[test]
    fn blocklist_http_server_observes_close_before_stopped() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        let _bl_lock = crate::blocklist::test_lock();
        let _url_guard = BlocklistBaseUrlGuard;
        assert_eq!(dns_shutdown(1), 1);

        let concurrent = blocklist_scheduler::downloader::MAX_CONCURRENT;
        // Client address of every connection the server accepted.
        let accepted = Arc::new(Mutex::new(Vec::<std::net::SocketAddr>::new()));
        // One message per connection that got its response head and is now
        // stalled mid-body.
        let (streaming_tx, streaming_rx) = std::sync::mpsc::channel::<std::net::SocketAddr>();
        let accepted_srv = accepted.clone();
        let (http_addr, server_handle) = runtime::process_block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, peer)) = listener.accept().await else {
                        break;
                    };
                    accepted_srv.lock().unwrap().push(peer);
                    let streaming_tx = streaming_tx.clone();
                    tokio::spawn(async move {
                        let mut req_buf = [0u8; 2048];
                        let _ = sock.read(&mut req_buf).await;
                        // Stall mid-body so reqwest keeps the TCP socket open.
                        let resp = concat!(
                            "HTTP/1.1 200 OK\r\n",
                            "Content-Type: text/plain\r\n",
                            "Content-Length: 1048576\r\n",
                            "\r\n",
                            "bad.example CNAME .\n"
                        );
                        if sock.write_all(resp.as_bytes()).await.is_ok() {
                            let _ = sock.flush().await;
                            let _ = streaming_tx.send(peer);
                            let mut drain = [0u8; 64];
                            while let Ok(n) = sock.read(&mut drain).await {
                                if n == 0 {
                                    break;
                                }
                            }
                        }
                    });
                }
            });
            (addr, handle)
        })
        .unwrap();

        blocklist_scheduler::sources::set_base_url_override(Some(format!(
            "http://127.0.0.1:{}",
            http_addr.port()
        )));

        let temp = tempfile::TempDir::new().unwrap();
        let state_path = temp.path().join("state.json");
        std::fs::write(
            &state_path,
            serde_json::json!({
                "blocklist": {
                    "enabled": true,
                    "categories": [{
                    "name": "Ads",
                    "identifier": "ads_tracking",
                    "level": "light",
                    "action": "nxdomain",
                    "enabled": true
                }]
                }
            })
            .to_string(),
        )
        .unwrap();

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let gen = dns_current_session_generation();
        let weak_state = Arc::downgrade(&get_state().expect("live state"));
        let weak_scope = Arc::downgrade(&runtime::active_scope().expect("live scope"));
        let state_c = CString::new(state_path.to_string_lossy().as_bytes()).unwrap();
        let dir_c = CString::new(temp.path().to_string_lossy().as_bytes()).unwrap();
        assert_eq!(
            unsafe { dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), gen) },
            1
        );

        let worker = std::thread::spawn(move || dns_force_blocklist_update_for_session(gen));
        // A refresh covers more lists than `MAX_CONCURRENT` and every
        // response stalls, so exactly that many downloads end up in flight.
        let mut streaming = Vec::new();
        for _ in 0..concurrent {
            streaming.push(
                streaming_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("every concurrent blocklist download must reach the server"),
            );
        }
        let open_before = open_client_sockets_to(http_addr, &accepted.lock().unwrap().clone());
        for peer in &streaming {
            assert!(
                open_before.iter().any(|(_, local)| local == peer),
                "stalled download {peer} must hold an open socket before the stop"
            );
        }

        let rc = stop_checking_at_publication(5_000, || {
            let accepted = accepted.lock().unwrap().clone();
            assert!(
                accepted.len() >= concurrent,
                "server accepted {} connections, expected at least {concurrent}",
                accepted.len()
            );
            let open = open_client_sockets_to(http_addr, &accepted);
            assert!(
                open.is_empty(),
                "blocklist download sockets still open at Stopped (0): {open:?} \
                 (server accepted {accepted:?})"
            );
            assert!(
                weak_state.upgrade().is_none(),
                "ModuleState must be dropped before Stopped (0)"
            );
            assert!(
                weak_scope.upgrade().is_none(),
                "SessionScope and HTTP download tasks must be dropped before Stopped (0)"
            );
        });
        assert_eq!(rc, 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert_eq!(
            worker.join().unwrap(),
            3,
            "in-flight force_update must report sessionRetired (3)"
        );
        server_handle.abort();
    }

    #[test]
    fn dns_probe_recursive_resolution_stalled_tls_handshake_closes_before_stopped() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::AsyncReadExt;

        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        let _doh_guard = LocalDohOverrideGuard;
        assert_eq!(dns_shutdown(1), 1);

        let (ca_pem, _server_tls) = local_doh_pem_and_server_tls();
        let accept_count = Arc::new(AtomicUsize::new(0));
        let accept_count_srv = Arc::clone(&accept_count);
        // Client address of every connection the server accepted.
        let accepted = Arc::new(Mutex::new(Vec::<std::net::SocketAddr>::new()));
        let accepted_srv = accepted.clone();
        let (accepted_tx, accepted_rx) = std::sync::mpsc::channel::<()>();
        let (closed_tx, closed_rx) = std::sync::mpsc::channel::<()>();

        // Raw TCP server that accepts connections and stalls the TLS handshake
        // forever without sending any ServerHello bytes.
        let (addr, server_handle) = runtime::process_block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, peer)) = listener.accept().await else {
                        break;
                    };
                    accepted_srv.lock().unwrap().push(peer);
                    let idx = accept_count_srv.fetch_add(1, Ordering::SeqCst);
                    let accepted_tx = accepted_tx.clone();
                    let closed_tx = closed_tx.clone();
                    tokio::spawn(async move {
                        if idx == 0 {
                            let _ = accepted_tx.send(());
                        }
                        let mut buf = [0u8; 256];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                        }
                        if idx == 0 {
                            let _ = closed_tx.send(());
                        }
                    });
                }
            });
            (addr, handle)
        })
        .unwrap();

        providers::set_local_doh_upstream(
            &format!("https://127.0.0.1:{}/dns-query", addr.port()),
            &ca_pem,
        )
        .unwrap();
        // Suppress dns_init warm-ups so ONLY dns_probe_recursive_resolution can
        // open a TCP connection to the stalled TLS server.
        providers::set_skip_init_warmup_for_test(true);

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let weak_state = Arc::downgrade(&get_state().expect("live state"));
        let weak_scope = Arc::downgrade(&runtime::active_scope().expect("live scope"));

        // Confirm dns_init opened zero connections before the recursive probe starts.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            accept_count.load(Ordering::SeqCst),
            0,
            "dns_init warm-ups must not connect to the stalled TLS server"
        );

        let (probe_entered_tx, probe_entered_rx) = std::sync::mpsc::sync_channel(1);
        query::set_recursive_probe_entered_signal(Some(probe_entered_tx));

        let probe_thread = std::thread::spawn(probe_direct_doh_in_process);
        probe_entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("probe_direct_doh_in_process must enter probe_recursive_resolution");
        accepted_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stalled TLS server must accept probe TCP connection after probe entered");
        assert!(
            accept_count.load(Ordering::SeqCst) >= 1,
            "stalled TLS server must observe TCP accept initiated by probe_recursive_resolution"
        );
        let accepted_before = accepted.lock().unwrap().clone();
        let open_before = open_client_sockets_to(addr, &accepted_before);
        assert!(
            open_before
                .iter()
                .any(|(_, local)| accepted_before.contains(local)),
            "the probe must hold open the connection the server accepted: \
             {open_before:?} (server accepted {accepted_before:?})"
        );

        let rc = stop_checking_at_publication(5_000, || {
            let accepted = accepted.lock().unwrap().clone();
            let open = open_client_sockets_to(addr, &accepted);
            assert!(
                open.is_empty(),
                "recursive probe sockets still open at Stopped (0): {open:?} \
                 (server accepted {accepted:?})"
            );
            assert!(
                weak_state.upgrade().is_none(),
                "ModuleState must be dropped before Stopped (0)"
            );
            assert!(
                weak_scope.upgrade().is_none(),
                "SessionScope and stalled handshake task must be dropped before Stopped (0)"
            );
        });
        assert_eq!(rc, 1);
        assert_eq!(dns_lifecycle_state(), 0);
        closed_rx
            .recv_timeout(Duration::from_millis(250))
            .expect("stalled TLS handshake TCP socket must close on shutdown");
        let (running, _, probe_ok) = probe_thread.join().unwrap();
        assert!(!running);
        assert!(!probe_ok);
        server_handle.abort();
    }

    #[test]
    fn dns_probe_network_dns_udp_socket_closes_before_stopped() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        let silent = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let silent_port = silent.local_addr().unwrap().port();
        silent
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (peer_tx, peer_rx) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((_, peer)) = silent.recv_from(&mut buf) {
                let _ = peer_tx.send(peer);
            }
        });

        forward::set_test_probe_port(silent_port);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);

        let probe_thread =
            std::thread::spawn(|| probe_network_dns_in_process(&["127.0.0.1".to_string()]));

        let client_addr = peer_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("silent UDP server must observe probe packet");
        assert!(
            std::net::UdpSocket::bind(client_addr).is_err(),
            "probe UDP socket must be open while in flight"
        );
        let open_before = open_sockets_holding(&[client_addr]);
        assert!(
            !open_before.is_empty(),
            "the scan must find the in-flight probe socket on {client_addr}"
        );

        // Checked while `Stopped (0)` is being published: a socket that closes
        // only after publication must fail here.
        let rc = stop_checking_at_publication(5_000, || {
            let open = open_sockets_holding(&[client_addr]);
            assert!(
                open.is_empty(),
                "probe UDP socket still open at Stopped (0): {open:?}"
            );
            assert!(
                std::net::UdpSocket::bind(client_addr).is_ok(),
                "probe UDP endpoint {client_addr} still bound at Stopped (0)"
            );
        });
        assert_eq!(rc, 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert!(!probe_thread.join().unwrap());
        reader.join().unwrap();
    }

    /// Connects to the resolver's TCP listener on `port`, asks for `name` and
    /// returns the stream once the answer arrived, so the listener's child for
    /// this connection is running and waiting for the next query.
    fn tcp_client_with_one_answer(port: u16, name: &str) -> std::net::TcpStream {
        use std::io::{Read, Write};
        let mut wire = vec![
            0x00, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in name.trim_end_matches('.').split('.') {
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.extend_from_slice(&[0, 0, 1, 0, 1]);
        let mut stream =
            std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&wire).unwrap();
        let mut len = [0u8; 2];
        stream
            .read_exact(&mut len)
            .expect("the TCP listener must answer");
        let mut answer = vec![0u8; u16::from_be_bytes(len) as usize];
        stream.read_exact(&mut answer).unwrap();
        stream
    }

    #[test]
    fn inflight_udp_query_during_shutdown_and_immediate_same_port_restart() {
        use bytes::Bytes;
        use hickory_proto::op::{Message, OpCode};
        use hickory_proto::rr::Record;

        let _g = ffi_lock();
        let _doh_guard = LocalDohOverrideGuard;
        assert_eq!(dns_shutdown(1), 1);

        let (ca_pem, server_tls) = local_doh_pem_and_server_tls();
        let (received_tx, received_rx) = std::sync::mpsc::channel::<()>();
        let (addr, server_handle) = runtime::process_block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let received_tx = received_tx.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let Ok(mut conn) = h2::server::handshake(tls).await else {
                            return;
                        };
                        while let Some(Ok((request, mut respond))) = conn.accept().await {
                            let received_tx = received_tx.clone();
                            tokio::spawn(async move {
                                let mut body = request.into_body();
                                let mut wire = Vec::new();
                                while let Some(Ok(chunk)) = body.data().await {
                                    wire.extend_from_slice(&chunk);
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                }
                                let Ok(query) = Message::from_vec(&wire) else {
                                    return;
                                };
                                let q = query.queries[0].clone();
                                if q.name().to_ascii().contains("held-query") {
                                    let _ = received_tx.send(());
                                    // Stall longer than session grace so shutdown aborts it.
                                    tokio::time::sleep(Duration::from_secs(10)).await;
                                }
                                let mut reply = Message::response(query.metadata.id, OpCode::Query);
                                reply.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    60,
                                    RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                                ));
                                reply.queries.push(q);
                                let resp_wire = reply.to_vec().unwrap();
                                let headers = http::Response::builder()
                                    .header("content-type", "application/dns-message")
                                    .header("content-length", resp_wire.len())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut send) = respond.send_response(headers, false) {
                                    let _ = send.send_data(Bytes::from(resp_wire), true);
                                }
                            });
                        }
                    });
                }
            });
            (addr, handle)
        })
        .unwrap();

        providers::set_local_doh_upstream(
            &format!("https://127.0.0.1:{}/dns-query", addr.port()),
            &ca_pem,
        )
        .unwrap();

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        assert_eq!(dns_bound_port(), port);

        let query_thread =
            std::thread::spawn(move || query_listener(port, "held-query.macdns-test.com", 1));
        received_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("held query must reach upstream");
        // An idle TCP client keeps a child of the TCP listener open: it got
        // its answer and the child waits for the next query (RFC 7766).
        let _idle_tcp_client = tcp_client_with_one_answer(port, "localhost");

        // Every listener socket, and every connection a TCP listener
        // accepted, has the listener's endpoint as its local address.
        let listener_endpoints = [
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port)),
            std::net::SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
        ];
        let open_before = open_sockets_holding(&listener_endpoints);
        assert!(
            open_before.len() >= 3,
            "the scan must find the UDP and TCP listeners and the idle TCP child: {open_before:?}"
        );
        let rc = stop_checking_at_publication(5_000, || {
            let open = open_sockets_holding(&listener_endpoints);
            assert!(
                open.is_empty(),
                "listener sockets or TCP children still open at Stopped (0): {open:?}"
            );
        });
        assert_eq!(rc, 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert_eq!(dns_bound_port(), 0);

        // Immediate restart on the exact same port must succeed.
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        assert_eq!(dns_bound_port(), port);
        assert_eq!(dns_lifecycle_state(), 1);

        let _ = query_thread.join();
        server_handle.abort();
    }

    #[test]
    fn concurrent_shutdowns_join_single_finalizer_and_preserve_restart() {
        let _g = ffi_lock();
        assert_eq!(dns_shutdown(1), 1);

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let gen1 = dns_current_session_generation();
        assert!(gen1 > 0);

        let commit = blocklist_scheduler::downloader::commit_guard();

        let barrier = Arc::new(std::sync::Barrier::new(2));
        let b1 = barrier.clone();
        let t1 = std::thread::spawn(move || {
            b1.wait();
            dns_shutdown_with_timeout(1, 100)
        });
        let b2 = barrier.clone();
        let t2 = std::thread::spawn(move || {
            b2.wait();
            dns_shutdown_with_timeout(1, 5_000)
        });

        let rc1 = t1.join().unwrap();
        assert_eq!(rc1, 0, "short-deadline shutdown must return Draining (0)");
        assert_eq!(dns_lifecycle_state(), 2);
        assert_eq!(dns_init(port), 0, "dns_init must be refused while Draining");

        drop(commit);
        let rc2 = t2.join().unwrap();
        assert_eq!(rc2, 1, "joined shutdown must return Stopped (1)");
        assert_eq!(
            teardown_executions_for_generation(gen1),
            1,
            "exactly one teardown must execute for generation {gen1}"
        );
        assert!(finalizer_runs_for_generation(gen1) <= 1);

        // Immediate restart after Draining -> Stopped must keep G+1 Serving.
        assert_eq!(dns_init(port), 1);
        let gen2 = dns_current_session_generation();
        assert!(gen2 > gen1);
        assert_eq!(dns_lifecycle_state(), 1);

        // Two concurrent short-deadline shutdowns racing Serving(G+1) -> Draining(G+1)
        // must spawn and execute the single background finalizer exactly once (`== 1`).
        let commit2 = blocklist_scheduler::downloader::commit_guard();
        let barrier2 = Arc::new(std::sync::Barrier::new(2));
        let b2_1 = barrier2.clone();
        let s1 = std::thread::spawn(move || {
            b2_1.wait();
            dns_shutdown_with_timeout(1, 100)
        });
        let b2_2 = barrier2.clone();
        let s2 = std::thread::spawn(move || {
            b2_2.wait();
            dns_shutdown_with_timeout(1, 100)
        });
        assert_eq!(s1.join().unwrap(), 0);
        assert_eq!(s2.join().unwrap(), 0);
        assert_eq!(dns_lifecycle_state(), 2);

        drop(commit2);
        assert_eq!(dns_wait_until_stopped(5_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert_eq!(
            finalizer_runs_for_generation(gen2),
            1,
            "exactly one background finalizer must execute for generation {gen2}"
        );
        assert_eq!(
            teardown_executions_for_generation(gen2),
            1,
            "exactly one teardown must execute for generation {gen2}"
        );

        // Restart to G+2 stays Serving.
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        let gen3 = dns_current_session_generation();
        assert!(gen3 > gen2);
        assert_eq!(dns_lifecycle_state(), 1);
    }

    #[test]
    fn waiter_resuming_after_restart_returns_cleanly_and_preserves_new_session() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        // Case A: waiter 2 blocked in `dns_shutdown_with_timeout` for G while G
        // finishes draining and G+1 immediately starts before waiter 2 resumes.
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let gen1 = dns_current_session_generation();
        let commit = blocklist_scheduler::downloader::commit_guard();
        assert_eq!(dns_shutdown_with_timeout(1, 80), 0);
        assert_eq!(dns_lifecycle_state(), 2);

        let (woke_tx, woke_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *DRAIN_WAKE_HOOK.lock().unwrap_or_else(|p| p.into_inner()) = Some((woke_tx, resume_rx));

        let waiter2 = std::thread::spawn(|| dns_shutdown_with_timeout(1, 5_000));
        // Give waiter2 a moment to enter wait_timeout on Draining(gen1).
        std::thread::sleep(Duration::from_millis(40));
        drop(commit);

        woke_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("waiter 2 must wake when G reaches Stopped");
        assert_eq!(finalizer_runs_for_generation(gen1), 1);
        assert_eq!(dns_lifecycle_state(), 0);

        // Restart immediately to G+1 BEFORE waiter 2 resumes.
        assert_eq!(dns_init(port), 1);
        let gen2 = dns_current_session_generation();
        assert!(gen2 > gen1);
        assert_eq!(dns_lifecycle_state(), 1);

        let _ = resume_tx.send(());
        assert_eq!(
            waiter2.join().unwrap(),
            1,
            "waiter 2 for G must return cleanly after G finished"
        );
        assert_eq!(
            dns_lifecycle_state(),
            1,
            "G+1 must remain Serving after waiter 2 resumes"
        );
        assert_eq!(dns_current_session_generation(), gen2);

        // Case B: waiter blocked in `dns_wait_until_stopped` for G+1 while G+1
        // finishes draining and G+2 immediately starts before waiter resumes.
        let commit2 = blocklist_scheduler::downloader::commit_guard();
        assert_eq!(dns_shutdown_with_timeout(1, 80), 0);
        assert_eq!(dns_lifecycle_state(), 2);

        let (woke_tx, woke_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *DRAIN_WAKE_HOOK.lock().unwrap_or_else(|p| p.into_inner()) = Some((woke_tx, resume_rx));

        let waiter_stop = std::thread::spawn(|| dns_wait_until_stopped(5_000));
        std::thread::sleep(Duration::from_millis(40));
        drop(commit2);

        woke_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("dns_wait_until_stopped waiter must wake when G+1 reaches Stopped");
        assert_eq!(finalizer_runs_for_generation(gen2), 1);

        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        let gen3 = dns_current_session_generation();
        assert!(gen3 > gen2);

        let _ = resume_tx.send(());
        // Waiter resumes cleanly (returns 0 because G+2 is already active) and
        // G+2 stays Serving untouched.
        assert_eq!(waiter_stop.join().unwrap(), 0);
        assert_eq!(dns_lifecycle_state(), 1);
        assert_eq!(dns_current_session_generation(), gen3);
    }

    #[test]
    fn shutdown_during_slow_dns_init_returns_draining_within_deadline() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        set_init_restore_delay_ms(400);
        let port = pick_test_port();
        let init_thread = std::thread::spawn(move || dns_init(port));

        // Wait until dns_init enters Initializing (state 1) while holding LIFECYCLE_LOCK.
        let wait_start = Instant::now();
        while dns_lifecycle_state() == 0 && wait_start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(dns_lifecycle_state(), 1);

        let started = Instant::now();
        let rc = dns_shutdown_with_timeout(1, 80);
        let elapsed = started.elapsed();
        assert_eq!(rc, 0, "shutdown must return Draining (0) at deadline");
        assert!(
            elapsed < Duration::from_millis(300),
            "shutdown exceeded deadline waiting for dns_init: {:?}",
            elapsed
        );

        assert_eq!(dns_wait_until_stopped(3_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert_eq!(init_thread.join().unwrap(), 0);
    }

    /// A host log callback can stall a stop. The stop must own its generation
    /// before it calls out, so a stop that stalls can never drain a generation
    /// started while it was stalled.
    #[test]
    fn stalled_stop_never_drains_a_generation_started_during_the_stall() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        let gen1 = dns_current_session_generation();
        assert!(gen1 > 0);

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_SHUTDOWN_REQUESTED_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));
        let stop_a = std::thread::spawn(|| dns_shutdown_with_timeout(1, 5_000));
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("stop A must reach its log callback");

        // Stop B and a restart run while stop A is stalled in its callback.
        let started = Instant::now();
        // The budget is long enough for a complete teardown, so stop B
        // returning 0 means it joined stop A's drain rather than ran out of time.
        let stop_b = dns_shutdown_with_timeout(1, 1_500);
        let stop_b_elapsed = started.elapsed();
        let restarted = dns_init(port);
        let restarted_gen = dns_current_session_generation();

        let _ = resume_tx.send(());
        let stop_a_rc = stop_a.join().unwrap();

        if restarted == 1 {
            assert_eq!(
                dns_current_session_generation(),
                restarted_gen,
                "stalled stop A drained generation {restarted_gen}, started after A was called"
            );
        }
        assert_eq!(
            stop_b, 0,
            "stop B must join the drain of generation {gen1} that stop A already owns"
        );
        assert!(
            stop_b_elapsed < Duration::from_millis(1_900),
            "stop B exceeded its deadline: {stop_b_elapsed:?}"
        );
        assert_eq!(restarted, 0, "no restart while generation {gen1} drains");
        assert_eq!(stop_a_rc, 1);
        assert_eq!(dns_lifecycle_state(), 0);

        assert_eq!(dns_init(port), 1);
        let gen2 = dns_current_session_generation();
        assert!(gen2 > gen1);
        let policy = CString::new(
            r#"{"overrides":[{"domain":"stall.corp.test","qtype":"A","value":"10.9.9.8"}],
                "forwardZones":[]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );
        let wire = query_listener(port, "stall.corp.test", 1).expect("generation 2 answers");
        assert_eq!(
            first_a_record(&wire),
            Some(std::net::Ipv4Addr::new(10, 9, 9, 8))
        );
        assert_eq!(dns_lifecycle_state(), 1);
        assert_eq!(dns_current_session_generation(), gen2);
    }

    /// Publishing `Stopped` rests on the generation check in `LIFECYCLE_STATE`.
    /// An unrelated holder of `LIFECYCLE_LOCK` must not push a finished stop
    /// past its deadline. The barrier sits where every path publishes, so the
    /// test holds whether the stop finishes itself or hands off to a
    /// finalizer.
    #[test]
    fn shutdown_publishes_within_deadline_while_lifecycle_lock_is_held() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;

        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_SHUTDOWN_BEFORE_PUBLISH_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));

        const BUDGET_MS: u64 = 600;
        const MARGIN: Duration = Duration::from_millis(150);
        let (returned_tx, returned_rx) = std::sync::mpsc::sync_channel(1);
        let stop_thread = std::thread::spawn(move || {
            let stop_id = std::thread::current().id();
            let started = Instant::now();
            let rc = dns_shutdown_with_timeout(1, BUDGET_MS);
            let elapsed = started.elapsed();
            let _ = returned_tx.send((rc, elapsed));
            stop_id
        });
        let publisher = entered_rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the stop or its finalizer must reach Stopped publication");

        let (held_tx, held_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (published_tx, published_rx) = std::sync::mpsc::sync_channel(1);
        let holder = std::thread::spawn(move || {
            let _held = LIFECYCLE_LOCK.lock();
            let _ = held_tx.send(());
            let _ = release_rx.recv();
            // Still holding the lock: it reports what it saw before it lets go.
            let _ = published_tx.send(dns_lifecycle_state());
        });
        held_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("holder must take LIFECYCLE_LOCK");
        let resumed = Instant::now();
        let _ = resume_tx.send(());

        assert_eq!(
            dns_wait_until_stopped(BUDGET_MS),
            1,
            "publication must complete while another thread holds LIFECYCLE_LOCK"
        );
        let publication = resumed.elapsed();
        assert!(
            publication < Duration::from_millis(BUDGET_MS),
            "publication took {publication:?} behind a held LIFECYCLE_LOCK"
        );

        let (rc, elapsed) = returned_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the stop must return");
        let stop_id = stop_thread.join().unwrap();
        let _ = release_tx.send(());
        assert_eq!(
            published_rx.recv_timeout(Duration::from_secs(10)),
            Ok(0),
            "Stopped must be published before the competing holder released the lock"
        );
        holder.join().unwrap();

        // The time the barrier itself held a synchronous stop does not count
        // against that stop's budget.
        let paused = TEST_PUBLICATION_PAUSE
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
            .expect("the barrier must record its pause");
        if publisher == stop_id {
            assert_eq!(rc, 1, "a stop that publishes Stopped itself returns 1");
            assert!(
                elapsed.saturating_sub(paused) < Duration::from_millis(BUDGET_MS) + MARGIN,
                "shutdown spent {:?} of its own time, past its {BUDGET_MS} ms deadline",
                elapsed.saturating_sub(paused)
            );
        } else {
            assert_eq!(
                rc, 0,
                "a stop that handed publication to a finalizer returns 0"
            );
            assert!(
                elapsed < Duration::from_millis(BUDGET_MS) + MARGIN,
                "shutdown returned after {elapsed:?}, past its {BUDGET_MS} ms deadline"
            );
        }
        assert_eq!(dns_lifecycle_state(), 0);
    }

    /// A policy call made while no generation serves must fail, even when the
    /// next generation is serving by the time the call gets `LIFECYCLE_LOCK`.
    #[test]
    fn policy_call_made_during_restart_never_reaches_the_next_generation() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        assert_eq!(dns_shutdown(1), 1);

        set_init_restore_delay_ms(600);
        let init_thread = std::thread::spawn(move || dns_init(port));
        let wait_start = Instant::now();
        while dns_lifecycle_state() == 0 && wait_start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(dns_lifecycle_state(), 1);
        assert_eq!(dns_current_session_generation(), 0);

        let apply = std::thread::spawn(|| {
            let policy = CString::new(
                r#"{"overrides":[{"domain":"restart.corp.test","qtype":"A","value":"10.123.0.1"}],
                    "forwardZones":[]}"#,
            )
            .unwrap();
            unsafe { dns_apply_policy_snapshot(policy.as_ptr(), std::ptr::null_mut(), 0) }
        });
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            dns_current_session_generation(),
            0,
            "the policy call must start before generation 2 serves"
        );

        assert_eq!(init_thread.join().unwrap(), 1);
        set_init_restore_delay_ms(0);
        assert!(dns_current_session_generation() > 0);
        assert_eq!(
            apply.join().unwrap(),
            0,
            "a policy call made with no serving generation must fail"
        );
        let wire = query_listener(port, "restart.corp.test", 1).expect("response");
        assert_ne!(
            first_a_record(&wire),
            Some(std::net::Ipv4Addr::new(10, 123, 0, 1)),
            "generation 2 served the override of a call made before it existed"
        );
    }

    /// A forwarding disable made while no generation serves must fail instead
    /// of disabling forwarding on the generation that starts while it waits.
    #[test]
    fn disable_forwarding_made_during_restart_never_reaches_the_next_generation() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        assert_eq!(dns_shutdown(1), 1);

        set_init_restore_delay_ms(600);
        let init_thread = std::thread::spawn(move || dns_init(port));
        let wait_start = Instant::now();
        while dns_lifecycle_state() == 0 && wait_start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(dns_lifecycle_state(), 1);
        assert_eq!(dns_current_session_generation(), 0);

        let disable = std::thread::spawn(|| dns_disable_forwarding());
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(
            dns_current_session_generation(),
            0,
            "the disable call must start before generation 2 serves"
        );

        assert_eq!(init_thread.join().unwrap(), 1);
        set_init_restore_delay_ms(0);
        assert!(dns_current_session_generation() > 0);
        assert_eq!(
            disable.join().unwrap(),
            0,
            "a forwarding disable made with no serving generation must fail"
        );
    }

    #[test]
    fn shutdown_commits_inflight_handle_wire_lookup_after_session_drain() {
        use bytes::Bytes;
        use hickory_proto::op::{Message, OpCode};
        use hickory_proto::rr::Record;

        let _g = ffi_lock();
        let _doh_guard = LocalDohOverrideGuard;
        assert_eq!(dns_shutdown(1), 1);
        let _history = HistoryGuard::enable();

        let (ca_pem, server_tls) = local_doh_pem_and_server_tls();
        let (received_tx, received_rx) = std::sync::mpsc::channel::<()>();
        let (addr, server_handle) = runtime::process_block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(server_tls);
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let acceptor = acceptor.clone();
                    let received_tx = received_tx.clone();
                    tokio::spawn(async move {
                        let Ok(tls) = acceptor.accept(stream).await else {
                            return;
                        };
                        let Ok(mut conn) = h2::server::handshake(tls).await else {
                            return;
                        };
                        while let Some(Ok((request, mut respond))) = conn.accept().await {
                            let received_tx = received_tx.clone();
                            tokio::spawn(async move {
                                let mut body = request.into_body();
                                let mut wire = Vec::new();
                                while let Some(Ok(chunk)) = body.data().await {
                                    wire.extend_from_slice(&chunk);
                                    let _ = body.flow_control().release_capacity(chunk.len());
                                }
                                let Ok(query) = Message::from_vec(&wire) else {
                                    return;
                                };
                                let q = query.queries[0].clone();
                                if q.name().to_ascii().contains("history-ffi-inflight") {
                                    let _ = received_tx.send(());
                                    // Finish within the 500 ms session grace period.
                                    tokio::time::sleep(Duration::from_millis(120)).await;
                                }
                                let mut reply = Message::response(query.metadata.id, OpCode::Query);
                                reply.add_answer(Record::from_rdata(
                                    q.name().clone(),
                                    60,
                                    RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                                ));
                                reply.queries.push(q);
                                let resp_wire = reply.to_vec().unwrap();
                                let headers = http::Response::builder()
                                    .header("content-type", "application/dns-message")
                                    .header("content-length", resp_wire.len())
                                    .body(())
                                    .unwrap();
                                if let Ok(mut send) = respond.send_response(headers, false) {
                                    let _ = send.send_data(Bytes::from(resp_wire), true);
                                }
                            });
                        }
                    });
                }
            });
            (addr, handle)
        })
        .unwrap();

        providers::set_local_doh_upstream(
            &format!("https://127.0.0.1:{}/dns-query", addr.port()),
            &ca_pem,
        )
        .unwrap();

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);

        let qthread = std::thread::spawn(move || {
            query_listener(port, "history-ffi-inflight.macdns-test.com", 1)
        });
        received_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("in-flight query must reach DoH upstream");

        assert_eq!(dns_shutdown_with_timeout(1, 5_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
        let _ = qthread.join();

        // No extra history flush: shutdown emitted flush strictly after
        // session.tracker + drop(session_rt), so this lookup is already in SQLite.
        assert!(
            history_log_names().contains(&"history-ffi-inflight.macdns-test.com".to_string()),
            "last in-flight lookup must be committed before Stopped (0)"
        );
        server_handle.abort();
    }

    #[test]
    fn delayed_history_writer_keeps_draining_until_real_ack_and_write_error_still_stops() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        let history_guard = HistoryGuard::enable();
        assert!(flush_history());

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        query_listener(port, "history-ffi-delayed.localhost", 1).expect("response");

        // Delay > shutdown_deadline (200ms) AND strictly > the old 2s flush wait.
        history::set_flush_delay_ms(2_500);
        let started = Instant::now();
        assert_eq!(dns_shutdown_with_timeout(1, 200), 0);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(dns_lifecycle_state(), 2);

        // Sleep past the old 2s flush wait and explicitly prove shutdown is
        // STILL Draining (did not falsely complete at 2s).
        let past_flush_timeout = Duration::from_millis(2_150);
        if let Some(rem) = past_flush_timeout.checked_sub(started.elapsed()) {
            std::thread::sleep(rem);
        }
        assert!(started.elapsed() >= past_flush_timeout);
        assert_eq!(
            dns_lifecycle_state(),
            2,
            "shutdown must stay Draining strictly past 2s until the writer acks"
        );
        assert_eq!(dns_wait_until_stopped(50), 0);

        assert_eq!(dns_wait_until_stopped(5_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert!(history_log_names().contains(&"history-ffi-delayed.localhost".to_string()));
        history::set_flush_delay_ms(0);

        // Real failed-commit case: install a SQLite BEFORE INSERT trigger on the
        // live, open DB so `Writer::commit()` genuinely attempts `insert_batch`
        // on a non-empty batch, receives an actual SQLite error, returns `false`,
        // and shutdown STILL transitions cleanly to Stopped (0).
        let db_path = history_guard.dir.path().join("query-history.sqlite");
        let conn = rusqlite::Connection::open(&db_path).expect("open real history sqlite DB");
        conn.execute_batch(
            "CREATE TRIGGER test_abort_lookups_insert \
             BEFORE INSERT ON lookups \
             BEGIN SELECT RAISE(ABORT, 'injected sqlite commit failure'); END;",
        )
        .expect("install abort trigger on lookups table");
        drop(conn);

        let failed_before = history::failed_commit_count_for_test();
        let port2 = pick_test_port();
        assert_eq!(dns_init(port2), 1);
        query_listener(port2, "history-ffi-commit-fail.localhost", 1).expect("response");
        assert_eq!(dns_shutdown_with_timeout(1, 3_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert!(
            history::failed_commit_count_for_test() > failed_before,
            "Writer::commit() must have genuinely failed on a non-empty batch"
        );
        assert!(
            !history_log_names().contains(&"history-ffi-commit-fail.localhost".to_string()),
            "aborted insert must not appear in history log"
        );
    }

    #[test]
    fn commit_guard_held_past_deadline_keeps_draining_until_released() {
        let _g = ffi_lock();
        assert_eq!(dns_shutdown(1), 1);

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let commit = blocklist_scheduler::downloader::commit_guard();

        assert_eq!(dns_shutdown_with_timeout(1, 100), 0);
        assert_eq!(dns_lifecycle_state(), 2);
        assert_eq!(dns_init(port), 0);
        assert_eq!(dns_wait_until_stopped(100), 0);

        drop(commit);
        assert_eq!(dns_wait_until_stopped(3_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
    }

    #[test]
    fn blocklist_configure_and_reload_stopped_succeed_while_force_update_fails() {
        let _g = ffi_lock();
        let _bl_lock = crate::blocklist::test_lock();
        assert_eq!(dns_shutdown(1), 1);
        blocklist_scheduler::stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = tempfile::TempDir::new().unwrap();
        let dir = temp.path();
        let versioned = crate::lmdb::containment::test_support::publish_env(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let state_path = dir.join("state.json");
        std::fs::write(
            &state_path,
            serde_json::json!({
                "blocklist": {
                    "enabled": true,
                    "categories": [{
                    "name": "Ads",
                    "identifier": "ads_tracking",
                    "level": "multi",
                    "action": "nxdomain",
                    "enabled": true
                }]
                }
            })
            .to_string(),
        )
        .unwrap();

        let state_c = CString::new(state_path.to_string_lossy().as_bytes()).unwrap();
        let dir_c = CString::new(dir.to_string_lossy().as_bytes()).unwrap();

        assert_eq!(
            unsafe { dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0) },
            1
        );
        assert_eq!(
            unsafe { dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0) },
            1
        );
        assert_eq!(dns_force_blocklist_update_for_session(0), -1);
        assert_eq!(
            unsafe { dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 999) },
            3
        );

        blocklist_scheduler::stop();
        crate::blocklist::reset_for_tests(&[&versioned]);
    }

    #[test]
    fn stop_restart_accepts_current_session_and_rejects_old_session() {
        let _g = ffi_lock();
        let _bl_lock = crate::blocklist::test_lock();
        assert_eq!(dns_shutdown(1), 1);
        blocklist_scheduler::stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = tempfile::TempDir::new().unwrap();
        let dir = temp.path();
        let versioned = crate::lmdb::containment::test_support::publish_env(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let state_path = dir.join("state.json");
        std::fs::write(
            &state_path,
            serde_json::json!({
                "blocklist": {
                    "enabled": true,
                    "categories": [{
                    "name": "Ads",
                    "identifier": "ads_tracking",
                    "level": "multi",
                    "action": "nxdomain",
                    "enabled": true
                }]
                }
            })
            .to_string(),
        )
        .unwrap();

        let state_c = CString::new(state_path.to_string_lossy().as_bytes()).unwrap();
        let dir_c = CString::new(dir.to_string_lossy().as_bytes()).unwrap();

        let port = pick_test_port();
        assert_eq!(dns_init(port), 1);
        let gen1 = dns_current_session_generation();
        assert_eq!(dns_shutdown(1), 1);

        assert_eq!(dns_init(port), 1);
        let _shutdown = InitGuard;
        let gen2 = dns_current_session_generation();
        assert!(gen2 > gen1);

        // Old session rejected everywhere.
        assert_eq!(
            unsafe { dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), gen1) },
            3
        );
        assert_eq!(
            unsafe { dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), gen1) },
            3
        );
        assert_eq!(dns_start_blocklist_scheduler_for_session(gen1), 0);
        assert_eq!(dns_force_blocklist_update_for_session(gen1), 3);

        // Current session accepted.
        assert_eq!(
            unsafe { dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), gen2) },
            1
        );
        assert_eq!(
            unsafe { dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), gen2) },
            1
        );

        crate::blocklist::reset_for_tests(&[&versioned]);
    }

    #[test]
    fn force_update_returns_session_retired_during_draining() {
        let _g = ffi_lock();
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_lifecycle_state(), 0);

        // Stopped: force_update ALWAYS returns -1 for both 0 and non-zero session IDs.
        assert_eq!(dns_force_blocklist_update_for_session(0), -1);
        assert_eq!(dns_force_blocklist_update_for_session(999), -1);

        // A held commit guard makes dns_init wait until it is released.
        let stopped_commit = blocklist_scheduler::downloader::commit_guard();
        let init_done = Arc::new(AtomicBool::new(false));
        let init_done_bg = Arc::clone(&init_done);
        let init_thread = std::thread::spawn(move || {
            let rc = dns_init(0);
            init_done_bg.store(true, Ordering::Release);
            rc
        });
        std::thread::sleep(Duration::from_millis(120));
        assert!(
            !init_done.load(Ordering::Acquire),
            "dns_init must wait until the commit guard is released"
        );
        drop(stopped_commit);
        assert_eq!(init_thread.join().unwrap(), 1);
        assert_eq!(dns_lifecycle_state(), 1);

        let gen = dns_current_session_generation();
        assert!(gen > 0);

        // Hold teardown open in Draining(gen) with the commit guard.
        let commit = blocklist_scheduler::downloader::commit_guard();
        assert_eq!(dns_shutdown_with_timeout(1, 80), 0);
        assert_eq!(dns_lifecycle_state(), 2);

        // During Draining(gen): force_update(gen) MUST return 3 (SessionRetired),
        // and force_update(0) MUST return -1.
        assert_eq!(
            dns_force_blocklist_update_for_session(gen),
            3,
            "force_update(G) during Draining(G) must return SessionRetired (3)"
        );
        assert_eq!(dns_force_blocklist_update_for_session(0), -1);

        drop(commit);
        assert_eq!(dns_wait_until_stopped(3_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
    }

    #[test]
    fn dns_snapshot_cache_retired_session_cannot_publish_under_new_epoch() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        use_test_cache_path(&dump);

        assert_eq!(dns_init(0), 1);
        let old_state = get_state().expect("session G state");
        let (key, entry) = positive_entry("retired-session-entry.example");
        let old_cache = old_state.cache.clone();
        block_on(async move {
            old_cache.insert(key, entry, 300).await;
            old_cache.flush_pending().await;
        })
        .unwrap();

        let (captured_tx, captured_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_SNAPSHOT_BEFORE_WRITE_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((captured_tx, resume_rx));

        let snap_thread = std::thread::spawn(|| dns_snapshot_cache());
        captured_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("dns_snapshot_cache must capture (state, path, epoch) before write");

        // Restart to G+1 while G's snapshot is poised to write.
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        std::fs::write(&dump, b"new-session-dump-sentinel").unwrap();

        let _ = resume_tx.send(());
        let rc = snap_thread.join().unwrap();
        assert_eq!(
            rc, -1,
            "retired session's dns_snapshot_cache must be rejected after restart"
        );
        assert_eq!(
            std::fs::read(&dump).unwrap(),
            b"new-session-dump-sentinel",
            "retired session's cache must never overwrite new session's dump"
        );
        unsafe { dns_set_cache_path(std::ptr::null()) };
    }

    #[test]
    fn stale_policy_and_ephemeral_routes_rejected_after_restart() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        // Policy snapshot built on G must be rejected if G restarts to G+1 before publish.
        assert_eq!(dns_init(0), 1);
        let (built_tx, built_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_POLICY_BEFORE_PUBLISH_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((built_tx, resume_rx));

        let policy_thread = std::thread::spawn(|| {
            let json = CString::new(
                r#"{"overrides":[{"domain":"stale.example","qtype":"A","value":"10.0.0.9"}],
                    "forwardZones":[{"domain":"stale.local","forwardIP":"10.0.0.53"}]}"#,
            )
            .unwrap();
            unsafe { dns_apply_policy_snapshot(json.as_ptr(), std::ptr::null_mut(), 0) }
        });
        built_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("policy build on G must reach publish hook");

        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let _ = resume_tx.send(());
        assert_eq!(
            policy_thread.join().unwrap(),
            0,
            "policy candidate built on retired session G must be rejected"
        );
        let g2_state = get_state().expect("G+1 state");
        let g2_policy = g2_state.policy.load();
        assert!(g2_policy
            .overrides
            .get_exact("stale.example", RecordType::A)
            .is_none());
        assert!(g2_policy.zones.entry_for("host.stale.local").is_none());

        // Ephemeral routes built on G+1 must be rejected if G+1 restarts to G+2 before publish.
        let (built_tx, built_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_EPHEMERAL_BEFORE_PUBLISH_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((built_tx, resume_rx));

        let eph_thread = std::thread::spawn(|| {
            let json =
                CString::new(r#"[{"domain":"stale.lan","forwardIP":"192.0.2.53"}]"#).unwrap();
            unsafe { dns_apply_ephemeral_routes(json.as_ptr()) }
        });
        built_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("ephemeral routes build on G+1 must reach publish hook");

        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let _ = resume_tx.send(());
        assert_eq!(
            eph_thread.join().unwrap(),
            0,
            "ephemeral routes built on retired session G+1 must be rejected"
        );
        let g3_state = get_state().expect("G+2 state");
        assert!(g3_state
            .ephemeral_zones
            .load()
            .entry_for("host.stale.lan")
            .is_none());
    }

    #[test]
    fn stale_policy_and_ephemeral_routes_captured_before_decode_rejected_after_restart() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        // Policy snapshot captured in gen 1 BEFORE JSON decode must be rejected
        // after restart to gen 2 and must not overwrite gen 2's policy.
        assert_eq!(dns_init(0), 1);
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_POLICY_BEFORE_DECODE_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));

        let stale_policy_thread = std::thread::spawn(|| {
            let json = CString::new(
                r#"{"overrides":[{"domain":"pre-decode-stale.example","qtype":"A","value":"10.0.0.9"}],
                    "forwardZones":[{"domain":"pre-decode.local","forwardIP":"10.0.0.53"}]}"#,
            )
            .unwrap();
            unsafe { dns_apply_policy_snapshot(json.as_ptr(), std::ptr::null_mut(), 0) }
        });
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("policy call on G must pause before JSON decode");

        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let g2_policy_json = CString::new(
            r#"{"overrides":[{"domain":"gen2.example","qtype":"A","value":"10.2.0.2"}],
                "forwardZones":[]}"#,
        )
        .unwrap();
        assert_eq!(
            unsafe { dns_apply_policy_snapshot(g2_policy_json.as_ptr(), std::ptr::null_mut(), 0) },
            1
        );

        let _ = resume_tx.send(());
        assert_eq!(
            stale_policy_thread.join().unwrap(),
            0,
            "policy call captured in gen 1 before decode must fail after restart to gen 2"
        );
        let g2_state = get_state().expect("gen 2 state");
        let g2_policy = g2_state.policy.load();
        assert!(g2_policy
            .overrides
            .get_exact("gen2.example", RecordType::A)
            .is_some());
        assert!(g2_policy
            .overrides
            .get_exact("pre-decode-stale.example", RecordType::A)
            .is_none());
        assert!(g2_policy.zones.entry_for("host.pre-decode.local").is_none());

        // Ephemeral routes captured in gen 2 BEFORE JSON decode must be rejected
        // after restart to gen 3 and must not overwrite gen 3's ephemeral routes.
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_EPHEMERAL_BEFORE_DECODE_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));

        let stale_eph_thread = std::thread::spawn(|| {
            let json =
                CString::new(r#"[{"domain":"pre-decode.lan","forwardIP":"192.0.2.53"}]"#).unwrap();
            unsafe { dns_apply_ephemeral_routes(json.as_ptr()) }
        });
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("ephemeral routes call on gen 2 must pause before JSON decode");

        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let g3_eph_json =
            CString::new(r#"[{"domain":"gen3.lan","forwardIP":"192.0.2.54"}]"#).unwrap();
        assert_eq!(
            unsafe { dns_apply_ephemeral_routes(g3_eph_json.as_ptr()) },
            1
        );

        let _ = resume_tx.send(());
        assert_eq!(
            stale_eph_thread.join().unwrap(),
            0,
            "ephemeral routes call captured in gen 2 before decode must fail after restart to gen 3"
        );
        let g3_state = get_state().expect("gen 3 state");
        assert!(g3_state
            .ephemeral_zones
            .load()
            .entry_for("host.gen3.lan")
            .is_some());
        assert!(g3_state
            .ephemeral_zones
            .load()
            .entry_for("host.pre-decode.lan")
            .is_none());
    }

    #[test]
    fn network_change_from_retired_session_opens_zero_connections_to_old_doh_server() {
        use bytes::Bytes;
        use hickory_proto::op::{Message, OpCode};
        use hickory_proto::rr::Record;
        use std::sync::atomic::AtomicUsize;

        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        let _doh_guard = LocalDohOverrideGuard;
        assert_eq!(dns_shutdown(1), 1);

        let (ca_pem, server_tls) = local_doh_pem_and_server_tls();

        let spawn_doh_server = |tls: Arc<rustls::ServerConfig>| {
            let tcp_accepts = Arc::new(AtomicUsize::new(0));
            let accepts_for_srv = Arc::clone(&tcp_accepts);
            let (addr, handle) = runtime::process_block_on(async move {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(tls);
                let handle = tokio::spawn(async move {
                    loop {
                        let Ok((stream, _)) = listener.accept().await else {
                            break;
                        };
                        accepts_for_srv.fetch_add(1, Ordering::SeqCst);
                        let acceptor = acceptor.clone();
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(stream).await else {
                                return;
                            };
                            let Ok(mut conn) = h2::server::handshake(tls).await else {
                                return;
                            };
                            while let Some(Ok((request, mut respond))) = conn.accept().await {
                                tokio::spawn(async move {
                                    let mut body = request.into_body();
                                    let mut wire = Vec::new();
                                    while let Some(Ok(chunk)) = body.data().await {
                                        wire.extend_from_slice(&chunk);
                                        let _ = body.flow_control().release_capacity(chunk.len());
                                    }
                                    let Ok(query) = Message::from_vec(&wire) else {
                                        return;
                                    };
                                    let mut reply =
                                        Message::response(query.metadata.id, OpCode::Query);
                                    let q = query.queries[0].clone();
                                    reply.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        60,
                                        RData::A(A(std::net::Ipv4Addr::new(93, 184, 216, 34))),
                                    ));
                                    reply.queries.push(q);
                                    let resp_wire = reply.to_vec().unwrap();
                                    let headers = http::Response::builder()
                                        .header("content-type", "application/dns-message")
                                        .header("content-length", resp_wire.len())
                                        .body(())
                                        .unwrap();
                                    if let Ok(mut send) = respond.send_response(headers, false) {
                                        let _ = send.send_data(Bytes::from(resp_wire), true);
                                    }
                                });
                            }
                        });
                    }
                });
                (addr, handle)
            })
            .unwrap();
            (addr, tcp_accepts, handle)
        };

        let (addr1, server1_accepts, server1_handle) = spawn_doh_server(Arc::clone(&server_tls));
        let (addr2, server2_accepts, server2_handle) = spawn_doh_server(server_tls);

        providers::set_local_doh_upstream(
            &format!("https://127.0.0.1:{}/dns-query", addr1.port()),
            &ca_pem,
        )
        .unwrap();
        assert_eq!(dns_init(0), 1);
        let port1 = dns_bound_port();
        assert!(query_listener(port1, "gen1-check.macdns-test.com", 1).is_some());
        assert!(server1_accepts.load(Ordering::SeqCst) >= 1);

        let (paused_tx, paused_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_NETWORK_CHANGE_AFTER_CACHE_CLEAR_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((paused_tx, resume_rx));

        let net_change_thread = std::thread::spawn(|| dns_notify_network_change());
        paused_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("gen 1 dns_notify_network_change must pause right after cache clear");

        // Shut down gen 1 completely and restart gen 2 against server 2.
        assert_eq!(dns_shutdown_with_timeout(1, 5_000), 1);
        let server1_accepts_after_gen1_stop = server1_accepts.load(Ordering::SeqCst);

        providers::set_local_doh_upstream(
            &format!("https://127.0.0.1:{}/dns-query", addr2.port()),
            &ca_pem,
        )
        .unwrap();
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let port2 = dns_bound_port();

        // Resume retired gen 1's dns_notify_network_change while gen 2 is active.
        let _ = resume_tx.send(());
        net_change_thread.join().unwrap();

        // Sleep past WARMUP_JITTER_MAX (150ms) and exercise gen 2 against server 2.
        std::thread::sleep(Duration::from_millis(250));
        assert!(query_listener(port2, "gen2-check.macdns-test.com", 1).is_some());
        assert!(server2_accepts.load(Ordering::SeqCst) >= 1);
        assert_eq!(
            server1_accepts.load(Ordering::SeqCst),
            server1_accepts_after_gen1_stop,
            "retired gen 1 dns_notify_network_change must open ZERO additional connections to gen 1 DoH server"
        );

        server1_handle.abort();
        server2_handle.abort();
    }

    #[test]
    fn shutdown_bounds_cache_dump_lock_to_deadline_and_completes_via_finalizer() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);

        assert_eq!(dns_init(0), 1);
        let gen = dns_current_session_generation();
        assert!(gen > 0);

        let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel(1);
        let holder = std::thread::spawn(move || {
            let _dump = cache_dump_lock();
            let _ = locked_tx.send(());
            std::thread::sleep(Duration::from_millis(400));
        });
        locked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder thread must acquire CACHE_DUMP_LOCK");

        let started = Instant::now();
        let rc = dns_shutdown_with_timeout(1, 50);
        let elapsed = started.elapsed();
        assert_eq!(
            rc, 0,
            "shutdown must return Draining (0) when CACHE_DUMP_LOCK is held past timeout_ms"
        );
        assert!(
            elapsed < Duration::from_millis(200),
            "shutdown must respect timeout_ms when CACHE_DUMP_LOCK is contended, took {:?}",
            elapsed
        );
        assert_eq!(dns_lifecycle_state(), 2);

        assert_eq!(
            dns_wait_until_stopped(2_000),
            1,
            "shutdown finalizer must reach Stopped (0) once CACHE_DUMP_LOCK releases"
        );
        assert_eq!(dns_lifecycle_state(), 0);
        assert_eq!(finalizer_runs_for_generation(gen), 1);
        holder.join().unwrap();
    }

    #[test]
    fn force_blocklist_update_frozen_abi_matrix() {
        let _g = ffi_lock();
        let _bl_lock = crate::blocklist::test_lock();
        assert_eq!(dns_shutdown(1), 1);
        blocklist_scheduler::stop();
        assert_eq!(dns_lifecycle_state(), 0);

        // 1. Stopped: both force(0) and force(999) MUST return -1.
        assert_eq!(dns_force_blocklist_update_for_session(0), -1);
        assert_eq!(dns_force_blocklist_update_for_session(999), -1);

        // 2. Serving(G) unconfigured: force(G) MUST return -1.
        assert_eq!(dns_init(0), 1);
        let gen1 = dns_current_session_generation();
        assert!(gen1 > 0);
        assert!(!blocklist_scheduler::has_scheduler_slot_for_test());
        assert_eq!(
            dns_force_blocklist_update_for_session(gen1),
            -1,
            "unconfigured Serving(G) must return -1"
        );

        // 3. Draining(G) with scheduler slot cleared during drain: force(G) MUST return 3.
        let commit = blocklist_scheduler::downloader::commit_guard();
        assert_eq!(dns_shutdown_with_timeout(1, 50), 0);
        assert_eq!(dns_lifecycle_state(), 2);
        assert!(
            !blocklist_scheduler::has_scheduler_slot_for_test(),
            "scheduler slot must be cleared during Draining(G)"
        );
        assert_eq!(
            dns_force_blocklist_update_for_session(gen1),
            3,
            "Draining(G) must return SessionRetired (3) even when scheduler slot is cleared"
        );
        assert_eq!(dns_force_blocklist_update_for_session(0), -1);

        drop(commit);
        assert_eq!(dns_wait_until_stopped(3_000), 1);
        assert_eq!(dns_lifecycle_state(), 0);
        assert_eq!(dns_force_blocklist_update_for_session(gen1), -1);

        // 4. Serving(G+1): force(G) MUST return 3.
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let gen2 = dns_current_session_generation();
        assert!(gen2 > gen1);
        assert_eq!(
            dns_force_blocklist_update_for_session(gen1),
            3,
            "Serving(G+1) must return SessionRetired (3) for stale session G"
        );
    }

    #[test]
    fn dns_init_ephemeral_port_serves_both_udp_and_tcp() {
        use std::io::{Read, Write};
        use std::net::{Ipv4Addr, TcpStream};

        let _g = ffi_lock();
        assert_eq!(dns_shutdown(1), 1);

        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let port = dns_bound_port();
        assert!(port > 0, "dns_init(0) must publish the actual bound port");

        // UDP query to 127.0.0.1:port.
        let udp_wire = query_listener(port, "ephemeral-udp.localhost", 1)
            .expect("UDP query to ephemeral bound port must succeed");
        assert_eq!(response_code(&udp_wire), 0);
        assert_eq!(first_a_record(&udp_wire), Some(Ipv4Addr::LOCALHOST));

        // TCP query (RFC 1035 2-byte length prefix) to the exact same 127.0.0.1:port.
        let mut query = vec![
            0x00, 0x02, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in "ephemeral-tcp.localhost".split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&1u16.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());

        let mut tcp = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .expect("TCP listener must be bound to the exact same ephemeral port as UDP");
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let len_prefix = (query.len() as u16).to_be_bytes();
        tcp.write_all(&len_prefix).unwrap();
        tcp.write_all(&query).unwrap();
        let mut resp_len = [0u8; 2];
        tcp.read_exact(&mut resp_len).unwrap();
        let mut resp_wire = vec![0u8; u16::from_be_bytes(resp_len) as usize];
        tcp.read_exact(&mut resp_wire).unwrap();

        assert_eq!(response_code(&resp_wire), 0);
        assert_eq!(first_a_record(&resp_wire), Some(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn test_hook_url_validation_rejects_invalid_and_non_loopback_hosts() {
        let _doh_guard = LocalDohOverrideGuard;
        let _url_guard = BlocklistBaseUrlGuard;
        let (ca_pem, _) = local_doh_pem_and_server_tls();

        // Local DoH upstream rejects non-loopback IPs and invalid URLs.
        assert!(providers::set_local_doh_upstream("https://1.1.1.1/dns-query", &ca_pem).is_err());
        assert!(providers::set_local_doh_upstream("@invalid-uri", &ca_pem).is_err());
        assert!(
            providers::set_local_doh_upstream("https://127.0.0.1:8443/dns-query", &ca_pem).is_ok()
        );
        assert!(providers::set_local_doh_upstream("https://[::1]:8443/dns-query", &ca_pem).is_ok());

        // Blocklist base URL rejects malformed URIs and non-loopback hosts.
        assert!(
            blocklist_scheduler::sources::set_validated_base_url_override("@invalid-uri").is_err()
        );
        assert!(
            blocklist_scheduler::sources::set_validated_base_url_override("http://example.com/")
                .is_err()
        );
        assert!(
            blocklist_scheduler::sources::set_validated_base_url_override("https://1.1.1.1/rpz")
                .is_err()
        );
        assert!(
            blocklist_scheduler::sources::set_validated_base_url_override("http://127.0.0.1:8080")
                .is_ok()
        );
        assert!(blocklist_scheduler::sources::has_base_url_override());
        assert!(
            blocklist_scheduler::sources::set_validated_base_url_override("https://[::1]:8443/rpz")
                .is_ok()
        );
        blocklist_scheduler::sources::set_base_url_override(None);
        assert!(!blocklist_scheduler::sources::has_base_url_override());
    }

    #[cfg(feature = "test-hooks")]
    #[test]
    fn ffi_test_hooks_return_minus_one_on_errors_and_clear_on_null_or_empty() {
        let _doh_guard = LocalDohOverrideGuard;
        let _url_guard = BlocklistBaseUrlGuard;
        let (ca_pem, _) = local_doh_pem_and_server_tls();
        let pem_c = CString::new(ca_pem).unwrap();

        // dns_test_set_local_doh_upstream: every error returns -1 (never 0).
        let non_loopback_doh = CString::new("https://1.1.1.1/dns-query").unwrap();
        let invalid_uri = CString::new("@invalid-uri").unwrap();
        let valid_doh = CString::new("https://127.0.0.1:8443/dns-query").unwrap();
        let bad_pem = CString::new("not-a-pem").unwrap();
        assert_eq!(
            unsafe { dns_test_set_local_doh_upstream(std::ptr::null(), pem_c.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_local_doh_upstream(valid_doh.as_ptr(), std::ptr::null()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_local_doh_upstream(non_loopback_doh.as_ptr(), pem_c.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_local_doh_upstream(invalid_uri.as_ptr(), pem_c.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_local_doh_upstream(valid_doh.as_ptr(), bad_pem.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_local_doh_upstream(valid_doh.as_ptr(), pem_c.as_ptr()) },
            1
        );
        assert_eq!(dns_test_clear_local_doh_upstream(), 1);

        // dns_test_set_blocklist_base_url: invalid/non-loopback -> -1; NULL/empty -> 1 & clear.
        let example_url = CString::new("http://example.com/").unwrap();
        let valid_bl = CString::new("http://127.0.0.1:9090").unwrap();
        let empty = CString::new("").unwrap();
        let invalid_utf8: [u8; 2] = [0xFF, 0x00];
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(invalid_uri.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(example_url.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(non_loopback_doh.as_ptr()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(invalid_utf8.as_ptr().cast()) },
            -1
        );
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(valid_bl.as_ptr()) },
            1
        );
        assert!(blocklist_scheduler::sources::has_base_url_override());
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(empty.as_ptr()) },
            1
        );
        assert!(!blocklist_scheduler::sources::has_base_url_override());
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(valid_bl.as_ptr()) },
            1
        );
        assert!(blocklist_scheduler::sources::has_base_url_override());
        assert_eq!(
            unsafe { dns_test_set_blocklist_base_url(std::ptr::null()) },
            1
        );
        assert!(!blocklist_scheduler::sources::has_base_url_override());
    }

    thread_local! {
        /// Set on threads whose lines the lock probe ignores: `dns_init` logs
        /// under `LIFECYCLE_LOCK` by design, and only stop paths are probed.
        /// The line that reports a stop aborting an init is a stop line and
        /// stays probed (`INIT_ABORTED_BY_STOP`).
        static LOCK_PROBE_EXEMPT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    const INIT_ABORTED_BY_STOP: &str = "dns_init aborted: concurrent shutdown claimed generation";
    static LOCK_PROBE_LINES: Mutex<Vec<String>> = Mutex::new(Vec::new());
    static LOCK_PROBE_VIOLATIONS: Mutex<Vec<String>> = Mutex::new(Vec::new());

    /// `LIFECYCLE_STATE` is held by other threads only for a moment. A thread
    /// that logs while holding it keeps it for the whole callback, so a
    /// `try_lock` that keeps failing for 100 ms means the logging thread holds it.
    fn lifecycle_state_held_by_logging_thread() -> bool {
        let started = Instant::now();
        loop {
            match LIFECYCLE_STATE.try_lock() {
                Ok(_) | Err(std::sync::TryLockError::Poisoned(_)) => return false,
                Err(std::sync::TryLockError::WouldBlock) => {
                    if started.elapsed() >= Duration::from_millis(100) {
                        return true;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
    }

    /// Records every line, and every line delivered while the logging thread
    /// holds `LIFECYCLE_LOCK` or `LIFECYCLE_STATE`.
    extern "C" fn probe_lifecycle_locks(_level: i32, _target: *const c_char, msg: *const c_char) {
        // SAFETY: the logging callback owns a valid C string for this call.
        let msg = unsafe { CStr::from_ptr(msg) }
            .to_string_lossy()
            .into_owned();
        if LOCK_PROBE_EXEMPT.with(std::cell::Cell::get) && !msg.starts_with(INIT_ABORTED_BY_STOP) {
            return;
        }
        let mut held = Vec::new();
        if LIFECYCLE_LOCK.is_held_by_current_thread() {
            held.push("LIFECYCLE_LOCK");
        }
        if lifecycle_state_held_by_logging_thread() {
            held.push("LIFECYCLE_STATE");
        }
        if !held.is_empty() {
            LOCK_PROBE_VIOLATIONS
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .push(format!("{held:?}: {msg}"));
        }
        LOCK_PROBE_LINES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(msg);
    }

    fn exempt_dns_init(port: c_ushort) -> c_int {
        LOCK_PROBE_EXEMPT.with(|e| e.set(true));
        let rc = dns_init(port);
        LOCK_PROBE_EXEMPT.with(|e| e.set(false));
        rc
    }

    fn lock_probe_saw(line: &str) -> bool {
        LOCK_PROBE_LINES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .any(|l| l == line)
    }

    /// The host log callback runs synchronously. A stop path or a finalizer
    /// that logged under `LIFECYCLE_LOCK` or `LIFECYCLE_STATE` would hold every
    /// other stop, `dns_init` and `dns_wait_until_stopped` for as long as the
    /// host takes.
    #[test]
    fn stop_paths_never_log_under_the_lifecycle_locks() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        let temp = tempfile::TempDir::new().unwrap();
        let _clear_path = ClearCachePath;
        use_test_cache_path(&temp.path().join("cache.dump"));
        let history = HistoryGuard::enable();
        LOCK_PROBE_LINES
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        LOCK_PROBE_VIOLATIONS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
        let _callback = log_hooks::install_test_log_callback(probe_lifecycle_locks);

        // Fast path, with a snapshot.
        assert_eq!(exempt_dns_init(0), 1);
        assert_eq!(dns_shutdown_with_timeout(0, 5_000), 1);
        assert!(lock_probe_saw("resolver shutdown complete"));

        // A stop that joins another stop's drain.
        assert_eq!(exempt_dns_init(0), 1);
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_SHUTDOWN_REQUESTED_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));
        let owner = std::thread::spawn(|| dns_shutdown_with_timeout(1, 5_000));
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the owning stop must claim the drain");
        let joiner = std::thread::spawn(|| dns_shutdown_with_timeout(1, 5_000));
        std::thread::sleep(Duration::from_millis(50));
        let _ = resume_tx.send(());
        assert_eq!(owner.join().unwrap(), 1);
        assert_eq!(joiner.join().unwrap(), 1);

        // Init-contention finalizer, with a snapshot.
        set_init_restore_delay_ms(400);
        let port = pick_test_port();
        let init_thread = std::thread::spawn(move || exempt_dns_init(port));
        let wait_start = Instant::now();
        while dns_lifecycle_state() == 0 && wait_start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(dns_lifecycle_state(), 1);
        assert_eq!(dns_shutdown_with_timeout(0, 80), 0);
        assert_eq!(dns_wait_until_stopped(5_000), 1);
        assert_eq!(init_thread.join().unwrap(), 0);
        set_init_restore_delay_ms(0);
        assert!(lock_probe_saw(
            "resolver shutdown complete (init-contention finalizer)"
        ));
        assert!(
            LOCK_PROBE_LINES
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .iter()
                .any(|l| l.starts_with(INIT_ABORTED_BY_STOP)),
            "the stop that aborted an init must report it"
        );

        // Cache-dump-contention finalizer.
        assert_eq!(exempt_dns_init(0), 1);
        let (locked_tx, locked_rx) = std::sync::mpsc::sync_channel(1);
        let holder = std::thread::spawn(move || {
            let _dump = cache_dump_lock();
            let _ = locked_tx.send(());
            std::thread::sleep(Duration::from_millis(400));
        });
        locked_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("holder thread must acquire CACHE_DUMP_LOCK");
        assert_eq!(dns_shutdown_with_timeout(1, 50), 0);
        assert_eq!(dns_wait_until_stopped(2_000), 1);
        holder.join().unwrap();
        assert!(lock_probe_saw(
            "resolver shutdown complete (cache-dump-contention finalizer)"
        ));

        // Generation finalizer waiting for a pending history flush.
        let port = pick_test_port();
        assert_eq!(exempt_dns_init(port), 1);
        query_listener(port, "lock-probe.localhost", 1).expect("response");
        history::set_flush_delay_ms(600);
        assert_eq!(dns_shutdown_with_timeout(1, 200), 0);
        assert_eq!(dns_wait_until_stopped(5_000), 1);
        history::set_flush_delay_ms(0);
        assert!(lock_probe_saw("resolver shutdown complete (finalizer)"));
        drop(history);

        let violations = LOCK_PROBE_VIOLATIONS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        assert!(
            violations.is_empty(),
            "lines logged under a lifecycle lock: {violations:#?}"
        );
    }

    /// Host log callback that takes 100 ms on the lines a stop reports last
    /// and records which of them reached the host. It stands in for a slow
    /// but non-blocking host.
    static SNAPSHOT_FAILURE_SEEN: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN_COMPLETE_SEEN: AtomicBool = AtomicBool::new(false);
    static CONTENTION_SNAPSHOT_SKIP_SEEN: AtomicBool = AtomicBool::new(false);
    static CONTENTION_COMPLETE_SEEN: AtomicBool = AtomicBool::new(false);
    extern "C" fn slow_on_final_stop_lines(
        _level: i32,
        _target: *const c_char,
        msg: *const c_char,
    ) {
        // SAFETY: the logging callback owns a valid C string for this call.
        let msg = unsafe { CStr::from_ptr(msg) }.to_string_lossy();
        let flag = if msg.contains("resolver cache snapshot failed") {
            &SNAPSHOT_FAILURE_SEEN
        } else if msg == "resolver shutdown complete" {
            &SHUTDOWN_COMPLETE_SEEN
        } else if msg.contains("shutdown snapshot skipped") {
            &CONTENTION_SNAPSHOT_SKIP_SEEN
        } else if msg.contains("resolver shutdown complete (init-contention finalizer)") {
            &CONTENTION_COMPLETE_SEEN
        } else {
            return;
        };
        std::thread::sleep(Duration::from_millis(100));
        flag.store(true, Ordering::SeqCst);
    }

    struct ClearCachePath;
    impl Drop for ClearCachePath {
        fn drop(&mut self) {
            unsafe { dns_set_cache_path(std::ptr::null()) };
        }
    }

    /// The Agent exits as soon as a stop returns `1`. By then the stop's own
    /// report has reached the host, and so has the report of the stop it
    /// joined.
    #[test]
    fn shutdown_returns_after_its_snapshot_failure_reached_the_host() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        let temp = tempfile::TempDir::new().unwrap();
        let blocker = temp.path().join("not-a-directory");
        std::fs::write(&blocker, b"").unwrap();
        let _clear_path = ClearCachePath;
        use_test_cache_path(&blocker.join("cache.bin"));
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        SNAPSHOT_FAILURE_SEEN.store(false, Ordering::SeqCst);
        SHUTDOWN_COMPLETE_SEEN.store(false, Ordering::SeqCst);
        let _callback = log_hooks::install_test_log_callback(slow_on_final_stop_lines);

        assert_eq!(dns_shutdown_with_timeout(0, 5_000), 1);
        assert!(
            SNAPSHOT_FAILURE_SEEN.load(Ordering::SeqCst),
            "`resolver cache snapshot failed` had not reached the host when the stop returned"
        );
        assert!(
            SHUTDOWN_COMPLETE_SEEN.load(Ordering::SeqCst),
            "`resolver shutdown complete` had not reached the host when the stop returned"
        );

        // A second stop joins the drain the first one owns and returns `1`
        // only after the owner's report reached the host.
        assert_eq!(dns_init(0), 1);
        SNAPSHOT_FAILURE_SEEN.store(false, Ordering::SeqCst);
        SHUTDOWN_COMPLETE_SEEN.store(false, Ordering::SeqCst);
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_SHUTDOWN_REQUESTED_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));
        let owner = std::thread::spawn(|| dns_shutdown_with_timeout(0, 5_000));
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the owning stop must claim the drain");
        let joiner = std::thread::spawn(|| {
            let rc = dns_shutdown_with_timeout(1, 5_000);
            (
                rc,
                SNAPSHOT_FAILURE_SEEN.load(Ordering::SeqCst),
                SHUTDOWN_COMPLETE_SEEN.load(Ordering::SeqCst),
            )
        });
        std::thread::sleep(Duration::from_millis(50));
        let _ = resume_tx.send(());
        assert_eq!(owner.join().unwrap(), 1);
        let (joined_rc, failure_seen, complete_seen) = joiner.join().unwrap();
        assert_eq!(joined_rc, 1);
        assert!(
            failure_seen,
            "the owner's snapshot failure had not reached the host when the joined stop returned"
        );
        assert!(
            complete_seen,
            "the owner's completion line had not reached the host when the joined stop returned"
        );
    }

    /// Lines a finalizer logs after the stop returned `0` reach the host
    /// before `dns_wait_until_stopped` reports `Stopped`.
    #[test]
    fn wait_until_stopped_returns_after_the_finalizer_lines_reached_the_host() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        CONTENTION_SNAPSHOT_SKIP_SEEN.store(false, Ordering::SeqCst);
        CONTENTION_COMPLETE_SEEN.store(false, Ordering::SeqCst);
        let _callback = log_hooks::install_test_log_callback(slow_on_final_stop_lines);

        set_init_restore_delay_ms(400);
        let port = pick_test_port();
        let init_thread = std::thread::spawn(move || dns_init(port));
        let wait_start = Instant::now();
        while dns_lifecycle_state() == 0 && wait_start.elapsed() < Duration::from_secs(2) {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(dns_lifecycle_state(), 1);
        assert_eq!(dns_shutdown_with_timeout(0, 80), 0);

        assert_eq!(dns_wait_until_stopped(5_000), 1);
        assert!(
            CONTENTION_SNAPSHOT_SKIP_SEEN.load(Ordering::SeqCst),
            "the finalizer's snapshot warning had not reached the host"
        );
        assert!(
            CONTENTION_COMPLETE_SEEN.load(Ordering::SeqCst),
            "the finalizer's completion line had not reached the host"
        );
        assert_eq!(init_thread.join().unwrap(), 0);
    }

    fn conn_generations(state: &ModuleState) -> Vec<u64> {
        state
            .pool
            .all()
            .iter()
            .flat_map(|p| p.conns.iter().map(|c| c.generation()))
            .collect()
    }

    /// The App's Flush Cache rebuilds the upstreams of the session it flushed,
    /// so the Agent no longer pairs it with `dns_notify_network_change`.
    #[test]
    fn dns_flush_cache_rebuilds_provider_conns() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let state = get_state().expect("state initialized");
        let before = conn_generations(&state);
        assert!(!before.is_empty(), "provider pool should have connections");

        dns_flush_cache();

        let after = conn_generations(&state);
        assert_eq!(after.len(), before.len());
        assert!(
            after.iter().zip(before.iter()).all(|(a, b)| a > b),
            "a cache flush must rebuild every provider connection"
        );
    }

    /// A flush captured by generation 1 that a restart overtakes after the
    /// cache clear must stop there: generation 1 is cleared, and generation 2
    /// keeps its cache and its provider connections.
    #[test]
    fn flush_overtaken_by_a_restart_acts_on_one_generation_only() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let gen1 = dns_current_session_generation();
        let gen1_state = get_state().expect("generation 1 state");
        let (gen1_key, gen1_entry) = positive_entry("flushed.example");
        let cache = gen1_state.cache.clone();
        let inserted = gen1_key.clone();
        process_block_on(async move {
            cache.insert(inserted, gen1_entry, 120).await;
            cache.flush_pending().await;
        })
        .unwrap();

        let (paused_tx, paused_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_FLUSH_BEFORE_REBUILD_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((paused_tx, resume_rx));
        let flush = std::thread::spawn(|| dns_flush_cache());
        paused_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("the flush must pause before its rebuild");

        let cache = gen1_state.cache.clone();
        assert!(
            process_block_on(async move { cache.get(&gen1_key).await })
                .unwrap()
                .is_none(),
            "the flush must clear generation {gen1}'s cache"
        );

        assert_eq!(dns_shutdown_with_timeout(1, 5_000), 1);
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let gen2 = dns_current_session_generation();
        assert!(gen2 > gen1);
        let gen2_state = get_state().expect("generation 2 state");
        let (gen2_key, gen2_entry) = positive_entry("kept.example");
        let cache = gen2_state.cache.clone();
        let inserted = gen2_key.clone();
        process_block_on(async move {
            cache.insert(inserted, gen2_entry, 120).await;
            cache.flush_pending().await;
        })
        .unwrap();
        let epoch_before = gen2_state.cache.capture_epoch();
        let conns_before = conn_generations(&gen2_state);

        let _ = resume_tx.send(());
        flush.join().unwrap();

        assert_eq!(
            gen2_state.cache.capture_epoch(),
            epoch_before,
            "a flush captured by generation {gen1} cleared generation {gen2}'s cache"
        );
        let cache = gen2_state.cache.clone();
        assert!(
            process_block_on(async move { cache.get(&gen2_key).await })
                .unwrap()
                .is_some(),
            "generation {gen2}'s cached answer was evicted"
        );
        assert_eq!(
            conn_generations(&gen2_state),
            conns_before,
            "a flush captured by generation {gen1} rebuilt generation {gen2}'s providers"
        );
        assert_eq!(dns_current_session_generation(), gen2);
    }

    /// A `dns_notify_network_change` admitted by generation 1 that stalls
    /// before taking `LIFECYCLE_LOCK` must not clear generation 2's cache or
    /// rebuild its providers once it resumes.
    #[test]
    fn retired_network_change_never_touches_the_restarted_session() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        providers::set_skip_init_warmup_for_test(true);
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let gen1 = dns_current_session_generation();
        assert!(gen1 > 0);

        let (paused_tx, paused_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_NETWORK_CHANGE_BEFORE_LOCK_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((paused_tx, resume_rx));
        let network_change = std::thread::spawn(|| dns_notify_network_change());
        paused_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("generation 1's network change must pause before LIFECYCLE_LOCK");

        assert_eq!(dns_shutdown_with_timeout(1, 5_000), 1);
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let gen2 = dns_current_session_generation();
        assert!(gen2 > gen1);
        let state = get_state().expect("generation 2 state");
        let key = crate::cache::CacheKey::from("kept.example", RecordType::A);
        let mut entry =
            crate::cache::CachedEntry::scaffold(hickory_proto::op::Message::query(), "Test".into());
        entry.expires_at = Instant::now() + Duration::from_secs(300);
        let cache = state.cache.clone();
        let inserted_key = key.clone();
        process_block_on(async move { cache.inner_insert_raw(inserted_key, entry).await }).unwrap();
        let epoch_before = state.cache.capture_epoch();
        let conn_generations = |state: &ModuleState| -> Vec<u64> {
            state
                .pool
                .all()
                .iter()
                .flat_map(|p| p.conns.iter().map(|c| c.generation()))
                .collect()
        };
        let conns_before = conn_generations(&state);

        let _ = resume_tx.send(());
        network_change.join().unwrap();

        assert_eq!(
            state.cache.capture_epoch(),
            epoch_before,
            "a network change admitted by generation {gen1} cleared generation {gen2}'s cache"
        );
        let cache = state.cache.clone();
        let still_cached = process_block_on(async move {
            cache.flush_pending().await;
            cache.iter().any(|(k, _)| *k == key)
        })
        .unwrap();
        assert!(
            still_cached,
            "generation {gen2}'s cached answer was evicted"
        );
        assert_eq!(
            conn_generations(&state),
            conns_before,
            "a network change admitted by generation {gen1} rebuilt generation {gen2}'s providers"
        );
        assert_eq!(dns_current_session_generation(), gen2);
    }

    static STALLING_ALREADY_INITIALIZED_ENTERED: AtomicBool = AtomicBool::new(false);
    extern "C" fn stall_on_already_initialized(
        _level: i32,
        _target: *const c_char,
        msg: *const c_char,
    ) {
        // SAFETY: the logging callback owns a valid C string for this call.
        let msg = unsafe { CStr::from_ptr(msg) }.to_string_lossy();
        if msg.contains("already initialized") {
            STALLING_ALREADY_INITIALIZED_ENTERED.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// `dns_init` on a serving resolver logs its idempotent answer. If that
    /// log ran while holding `LIFECYCLE_STATE`, a slow host would hold every
    /// stop and every `dns_wait_until_stopped` past its deadline.
    #[test]
    fn idempotent_init_log_never_holds_a_stop_past_its_deadline() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        STALLING_ALREADY_INITIALIZED_ENTERED.store(false, Ordering::SeqCst);
        let _callback = log_hooks::install_test_log_callback(stall_on_already_initialized);

        let second_init = std::thread::spawn(|| dns_init(0));
        let wait_started = Instant::now();
        while !STALLING_ALREADY_INITIALIZED_ENTERED.load(Ordering::SeqCst) {
            assert!(wait_started.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }

        let started = Instant::now();
        let waited = dns_wait_until_stopped(100);
        let wait_elapsed = started.elapsed();
        assert_eq!(waited, 0, "the resolver is still serving");
        assert!(
            wait_elapsed < Duration::from_millis(300),
            "dns_wait_until_stopped(100) returned after {wait_elapsed:?}"
        );
        let started = Instant::now();
        let rc = dns_shutdown_with_timeout(1, 300);
        let stop_elapsed = started.elapsed();
        assert!(
            stop_elapsed < Duration::from_millis(500),
            "dns_shutdown_with_timeout(1, 300) returned after {stop_elapsed:?}"
        );
        assert_eq!(second_init.join().unwrap(), 1);
        if rc == 0 {
            assert_eq!(dns_wait_until_stopped(5_000), 1);
        }
    }

    /// Host log callback that stalls on the scheduler's not-started error and
    /// signals once it has entered.
    static STALLING_SCHEDULER_ERROR_ENTERED: AtomicBool = AtomicBool::new(false);
    extern "C" fn stall_on_scheduler_error(
        _level: i32,
        _target: *const c_char,
        msg: *const c_char,
    ) {
        // SAFETY: the logging callback owns a valid C string for this call.
        let msg = unsafe { CStr::from_ptr(msg) }.to_string_lossy();
        if msg.contains("periodic refresh is off") {
            STALLING_SCHEDULER_ERROR_ENTERED.store(true, Ordering::SeqCst);
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// `dns_start_blocklist_scheduler_for_session` logs its failure. Logging
    /// while it holds the scheduler slot would hold a stop, which takes the
    /// same slot, past its deadline.
    #[test]
    fn scheduler_start_failure_log_never_holds_a_stop_past_its_deadline() {
        let _g = ffi_lock();
        let _reset = TestHookResetGuard;
        assert_eq!(dns_shutdown(1), 1);
        blocklist_scheduler::stop();
        assert_eq!(dns_init(0), 1);
        let _shutdown = InitGuard;
        let gen = dns_current_session_generation();
        STALLING_SCHEDULER_ERROR_ENTERED.store(false, Ordering::SeqCst);
        let _callback = log_hooks::install_test_log_callback(stall_on_scheduler_error);

        let start = std::thread::spawn(move || dns_start_blocklist_scheduler_for_session(gen));
        let wait_started = Instant::now();
        while !STALLING_SCHEDULER_ERROR_ENTERED.load(Ordering::SeqCst) {
            assert!(wait_started.elapsed() < Duration::from_secs(3));
            std::thread::sleep(Duration::from_millis(5));
        }

        let started = Instant::now();
        let rc = dns_shutdown_with_timeout(1, 300);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(500),
            "dns_shutdown_with_timeout(1, 300) returned after {elapsed:?}"
        );
        assert_eq!(
            start.join().unwrap(),
            0,
            "the scheduler was never configured"
        );
        if rc == 0 {
            assert_eq!(dns_wait_until_stopped(5_000), 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Kept Fresh counts only popular keys whose entry is fresh now, and its
    /// traffic estimate is one refresh per TTL for each of them.
    #[test]
    fn live_cache_stats_counts_fresh_popular_entries() {
        use crate::cache::{CacheKey, CachedEntry};
        use hickory_proto::op::Message;
        use std::collections::HashSet;
        use std::time::Instant;

        let cache = DnsCache::new(1 << 20);
        let entry = |ttl: u32, fresh: bool| {
            let mut entry = CachedEntry::scaffold(Message::query(), "Test".into());
            entry.original_ttl_secs = ttl;
            entry.expires_at = if fresh {
                Instant::now() + Duration::from_secs(u64::from(ttl))
            } else {
                Instant::now() - Duration::from_secs(1)
            };
            entry
        };
        let fresh_a = CacheKey::from("fresh.example", RecordType::A);
        let fresh_aaaa = CacheKey::from("fresh.example", RecordType::AAAA);
        let expired = CacheKey::from("expired.example", RecordType::A);
        let not_popular = CacheKey::from("other.example", RecordType::A);
        let missing = CacheKey::from("missing.example", RecordType::A);
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            cache
                .inner_insert_raw(fresh_a.clone(), entry(300, true))
                .await;
            cache
                .inner_insert_raw(fresh_aaaa.clone(), entry(60, true))
                .await;
            cache
                .inner_insert_raw(expired.clone(), entry(300, false))
                .await;
            cache.inner_insert_raw(not_popular, entry(10, true)).await;
            cache.flush_pending().await;
        });
        let popular: HashSet<_> = [fresh_a, fresh_aaaa, expired, missing].into();

        let stats = live_cache_stats(&cache, &popular, Instant::now());

        assert_eq!(stats.in_cache, 2);
        assert!((stats.refreshes_per_second - (1.0 / 300.0 + 1.0 / 60.0)).abs() < 1e-9);
        assert_eq!(
            live_cache_stats(&cache, &HashSet::new(), Instant::now()),
            crate::history::LiveCacheStats::default()
        );
    }

    #[test]
    fn log_only_toggle_does_not_require_rebuild() {
        let prev = crate::config::ResolverOptions::default();
        let mut next = prev.clone();
        next.log_queries = !prev.log_queries;
        assert!(!needs_provider_rebuild(&prev, &next));
        assert!(!needs_cache_flush(&prev, &next));
    }

    #[test]
    fn dnssec_toggle_requires_rebuild_and_flush() {
        let prev = crate::config::ResolverOptions::default();
        let mut next = prev.clone();
        next.dnssec = !prev.dnssec;
        assert!(needs_provider_rebuild(&prev, &next));
        assert!(needs_cache_flush(&prev, &next));
    }

    #[test]
    fn snapshot_count_to_c_int_saturates_on_overflow() {
        assert_eq!(snapshot_count_to_c_int(42), 42);
        assert_eq!(snapshot_count_to_c_int(c_int::MAX as usize + 1), c_int::MAX);
    }

    /// The user local-zone FFI mutated `local_zones` live, outside the
    /// `ArcSwap` policy snapshot, and was removed. If the product needs user
    /// local zones, they travel through `PolicySnapshotDto` so overrides,
    /// forward zones and local zones publish as one validated snapshot.
    #[test]
    fn user_local_zone_ffi_stays_deleted() {
        let exports = exported_names();
        for deleted in [
            "dns_upsert_local_zone",
            "dns_remove_local_zone",
            "dns_clear_local_zones",
        ] {
            assert!(
                !exports.contains(&deleted.to_string()),
                "{deleted} publishes local zones outside the ArcSwap policy snapshot"
            );
        }
    }

    /// The incremental override and forward-zone FFI applied user policy entry
    /// by entry, so a rejected entry left a half-applied policy live, and was
    /// removed. `dns_apply_policy_snapshot` is the only way user policy reaches
    /// the resolver, and it validates the whole candidate before one `ArcSwap`
    /// publication. Re-exporting any of these names restores the second update
    /// model.
    #[test]
    fn incremental_policy_ffi_stays_deleted() {
        let exports = exported_names();
        for deleted in [
            "dns_set_override",
            "dns_remove_override",
            "dns_clear_overrides",
            "dns_upsert_forward_zone",
            "dns_upsert_stub_zone",
            "dns_remove_forward_zone",
            "dns_clear_forward_zones",
        ] {
            assert!(
                !exports.contains(&deleted.to_string()),
                "{deleted} mutates policy incrementally instead of publishing one validated snapshot"
            );
        }
        assert!(
            exports.contains(&"dns_apply_policy_snapshot".to_string()),
            "the snapshot export that replaced the incremental FFI is missing"
        );
    }

    /// Names of every `extern "C"` export in this file. Collects the names
    /// rather than searching the whole source so a name spelled out in a
    /// caller's assertion cannot match itself.
    fn exported_names() -> Vec<String> {
        let source = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/lib.rs"))
            .expect("lib.rs must be readable from the crate manifest dir");
        let exports: Vec<String> = source
            .lines()
            .filter_map(|line| line.split_once("extern \"C\" fn "))
            .filter_map(|(_, rest)| rest.split('(').next())
            .map(|name| name.trim().to_string())
            .collect();
        assert!(
            !exports.is_empty(),
            "the export scanner no longer matches the crate"
        );
        exports
    }
}
