// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! In-process blocklist scheduler. It runs in two phases so the boot HTTP
//! refresh does not race NetworkExtension activation:
//!
//! 1. `configure_from_state` loads LMDB synchronously and stores the paths in the slot.
//! 2. `start_for_session` spawns the refresh loop. The host calls it after `NetworkReadySignal`.
//!
//! Swift drives them through `dns_configure_blocklist_from_state` and
//! `dns_start_blocklist_scheduler_for_session`.
//!
//! Lock order, for every path that reads the selection and publishes from it:
//! `state.json.lock` -> `commit_guard` -> `BLOCKLIST_PUBLISH_LOCK` ->
//! `LIVE_GENERATION`. A host call waits for `state.json.lock` on its own
//! thread. A refresh worker waits for it only while its generation is
//! current ([`acquire_state_lock_for`]), because a `saveFullConfig` bounce
//! holds it while the stop retires the generation, and never while it holds
//! `commit_guard`.

use crate::lmdb::BlocklistError;
use log::{info, warn};
use macdns_config::file_lock::{self, CancelableLockError, LockErrorKind, StateLockGuard};
use rand::{rng, RngExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;

pub mod categories;
pub mod downloader;
pub mod settings;
pub mod sources;
pub(crate) mod state_source;

/// Refresh cadence. Must match `MaintenanceManager.updateInterval` in
/// Sources/MacDNSAgent/Services/MaintenanceManager.swift. Changing it is a
/// behavior change, not cleanup.
const TICK_INTERVAL: Duration = Duration::from_secs(60 * 60);

struct SchedulerHandle {
    session_id: u64,
    handle: JoinHandle<()>,
}

struct SchedulerState {
    /// The `state.json` whose `blocklist` fragment is the selection.
    state_path: PathBuf,
    blocklists_dir: PathBuf,
    handle: Option<SchedulerHandle>,
}

#[cfg(test)]
type StartBeforeLockHook = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);
#[cfg(test)]
static TEST_START_BEFORE_LOCK_HOOK: Mutex<Option<StartBeforeLockHook>> = Mutex::new(None);
/// Pauses `configure_from_state` / `reload_from_state` right before they
/// wait for the commit guard.
#[cfg(test)]
static TEST_SESSION_CALL_BEFORE_COMMIT_HOOK: Mutex<Option<StartBeforeLockHook>> = Mutex::new(None);

#[cfg(test)]
fn pause_before_commit_for_test() {
    let hook = TEST_SESSION_CALL_BEFORE_COMMIT_HOOK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .take();
    if let Some((entered_tx, resume_rx)) = hook {
        let _ = entered_tx.send(());
        let _ = resume_rx.recv();
    }
}

static SCHEDULER: OnceLock<Mutex<Option<SchedulerState>>> = OnceLock::new();
/// The unified session generation bound by `dns_init` via `activate_session`.
static LIVE_GENERATION: Mutex<Option<Generation>> = Mutex::new(None);
// Periodic refresh and "Update Now" share temp and current paths, so the
// whole download/build/publish/reload sequence is serialized, not only the
// final swap.
static REFRESH_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
/// Taken once per completed refresh, before its stamp waits for any lock.
static REFRESH_COMPLETION_SEQ: AtomicU64 = AtomicU64::new(0);
/// The last sequence whose stamp reached `state.json`. Read and written only
/// under `commit_guard`, so a delayed earlier completion never writes over a
/// later one.
static LAST_STAMPED_SEQ: AtomicU64 = AtomicU64::new(0);
/// How often a refresh worker waiting for `state.json.lock` checks that its
/// generation is still current.
const STATE_LOCK_POLL: Duration = Duration::from_millis(10);
/// Seconds between the Unix epoch and `CFAbsoluteTime` 0 (2001-01-01).
const CF_ABSOLUTE_TIME_EPOCH: f64 = 978_307_200.0;

/// What a forced refresh left the selected lists in. A selected list that is
/// not loaded at all is an error instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForcedRefresh {
    /// Every selected list was refreshed. `changed` says whether any file was
    /// published.
    Refreshed { changed: bool },
    /// Every selected list is loaded, but at least one could not be refreshed
    /// and keeps filtering with the database it already had.
    LoadedStale,
    /// The session that admitted this refresh was retired before completion.
    SessionRetired,
}

#[derive(Debug)]
pub(crate) enum SessionBlocklistResult {
    Ok,
    SessionRetired,
    Error(BlocklistError),
}

/// One session lifetime. `dns_init` binds a single `session_generation` via
/// `activate_session(id)`, and shutdown retires it under `commit_guard()`.
/// Every refresh operation carries the generation that started it: aborting the
/// scheduler task cannot cancel a `spawn_blocking` closure that already
/// started, so the closure re-checks its generation under the publication guard
/// before writing `.current` or `.info` or reloading the live snapshot.
#[derive(Clone, Debug)]
pub(crate) struct Generation {
    id: u64,
    live: Arc<AtomicBool>,
}

impl Generation {
    pub(crate) fn with_id(id: u64) -> Self {
        Self {
            id,
            live: Arc::new(AtomicBool::new(true)),
        }
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        static TEST_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(10_000);
        Self::with_id(TEST_ID.fetch_add(1, Ordering::Relaxed))
    }

    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn is_current(&self) -> bool {
        self.live.load(Ordering::SeqCst)
    }

    pub(crate) fn retire(&self) {
        self.live.store(false, Ordering::SeqCst);
    }
}

impl std::fmt::Display for Generation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.id)
    }
}

fn slot() -> &'static Mutex<Option<SchedulerState>> {
    SCHEDULER.get_or_init(|| Mutex::new(None))
}

fn refresh_lock() -> &'static tokio::sync::Mutex<()> {
    REFRESH_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

/// Random 0–5min offset added to every tick so installs that booted at the
/// same wall-clock moment (fleet OS update, synchronized logins) don't hit
/// the Hagezi CDN at the same second every hour.
fn refresh_jitter() -> Duration {
    Duration::from_secs(rng().random_range(0..=300))
}

/// Binds the scheduler to the single session generation produced by `dns_init`.
pub(crate) fn activate_session(session_id: u64) {
    let _commit = downloader::commit_guard();
    let mut guard = LIVE_GENERATION.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(prev) = guard.take() {
        prev.retire();
    }
    let mut sched = slot().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(state) = sched.as_mut() {
        if let Some(old) = state.handle.take() {
            old.handle.abort();
        }
    }
    *guard = Some(Generation::with_id(session_id));
}

fn live_generation_matching(expected_session: u64) -> Option<Generation> {
    let guard = LIVE_GENERATION.lock().unwrap_or_else(|p| p.into_inner());
    guard
        .as_ref()
        .filter(|g| g.id == expected_session && g.is_current())
        .cloned()
}

/// Rechecks, under `commit_guard -> BLOCKLIST_PUBLISH_LOCK`, that the call is
/// still admitted exactly as it was before it waited for those locks.
fn still_admitted_locked(expected_session: u64, admitted: crate::SessionAdmission) -> bool {
    crate::session_admission(expected_session) == Some(admitted)
        && (expected_session == 0 || live_generation_matching(expected_session).is_some())
}

/// Blocks this thread until it holds `state.json.lock` (reentrant). Only
/// for host calls, which wait on their own thread.
fn acquire_state_lock(state_path: &Path) -> Result<StateLockGuard, BlocklistError> {
    file_lock::acquire(state_path).map_err(|error| {
        BlocklistError::Config(format!("cannot lock {}: {error}", state_path.display()))
    })
}

/// `state.json.lock` for a host `configure` or `reload`. `Ok(None)` when the
/// path is valid but the disk refuses the lock (a `state.json` that is a
/// directory, a support directory that cannot hold the lock file, I/O):
/// that `state.json` is unusable, so the call filters with the default
/// profile and touches no file (CTO decision Q4). A path refused as an
/// argument stays an error.
fn acquire_host_state_lock(
    state_path: &Path,
    caller: &str,
) -> Result<Option<StateLockGuard>, BlocklistError> {
    match file_lock::acquire(state_path) {
        Ok(guard) => Ok(Some(guard)),
        Err(error) => match error.kind {
            LockErrorKind::MissingParent
            | LockErrorKind::IsDirectory
            | LockErrorKind::NotRegularFile
            | LockErrorKind::Io => {
                warn!(
                    "blocklist {caller}: cannot lock {} ({error}); filtering with the default profile",
                    state_path.display()
                );
                Ok(None)
            }
            LockErrorKind::InvalidPath
            | LockErrorKind::UnknownToken
            | LockErrorKind::Unsupported => Err(BlocklistError::Config(format!(
                "cannot lock {}: {error}",
                state_path.display()
            ))),
        },
    }
}

/// The selection of `state_path` under its lock, or the default profile when
/// `locked` is false because the lock was refused.
fn selection_for(
    state_path: &Path,
    blocklists_dir: &Path,
    locked: bool,
) -> Result<crate::lmdb::BlocklistConfig, BlocklistError> {
    let translated = if locked {
        state_source::load_from_state(state_path, blocklists_dir)?
    } else {
        state_source::default_profile(blocklists_dir)?
    };
    Ok(translated.config)
}

/// Why a refresh worker went without `state.json.lock`.
#[derive(Debug)]
enum WorkerLockError {
    /// The generation retired while the worker waited.
    Retired,
    Failed(BlocklistError),
}

/// `state.json.lock` for a refresh worker of `generation`. The wait ends as
/// soon as the generation retires: a `saveFullConfig` bounce holds the lock
/// while its stop retires the generation and then waits for this worker.
/// The caller holds no `commit_guard` here.
fn acquire_state_lock_for(
    state_path: &Path,
    generation: &Generation,
) -> Result<StateLockGuard, WorkerLockError> {
    if !generation.is_current() {
        return Err(WorkerLockError::Retired);
    }
    let retired = || !generation.is_current();
    match file_lock::acquire_cancelable(state_path, &retired, STATE_LOCK_POLL) {
        Ok(guard) => Ok(guard),
        Err(CancelableLockError::Cancelled) => Err(WorkerLockError::Retired),
        Err(CancelableLockError::Lock(error)) => Err(WorkerLockError::Failed(
            BlocklistError::Config(format!("cannot lock {}: {error}", state_path.display())),
        )),
    }
}

/// Reads the `blocklist` fragment of `state_path`, loads LMDB for it and
/// stores the paths in the scheduler slot, under the lock order of the module
/// docs. A `state.json` this build cannot use or cannot lock configures the
/// default profile ([`state_source::load_from_state`],
/// [`acquire_host_state_lock`]).
///
/// - `expected_session == 0` is accepted only when the resolver is `Stopped`
///   (`SessionRetired` when `Draining` or `Serving`).
/// - `expected_session > 0` requires `Serving` and matching `LIVE_GENERATION`.
///
/// Admission is classified before waiting for the locks and must still hold
/// once they are acquired.
pub(crate) fn configure_from_state(
    state_path: &Path,
    blocklists_dir: &Path,
    expected_session: u64,
) -> SessionBlocklistResult {
    let Some(admitted) = crate::session_admission(expected_session) else {
        return SessionBlocklistResult::SessionRetired;
    };
    let state_lock = match acquire_host_state_lock(state_path, "configure") {
        Ok(guard) => guard,
        Err(e) => return SessionBlocklistResult::Error(e),
    };
    #[cfg(test)]
    pause_before_commit_for_test();
    let _commit = downloader::commit_guard();
    let _publish = crate::blocklist::publish_lock();
    if !still_admitted_locked(expected_session, admitted) {
        return SessionBlocklistResult::SessionRetired;
    }
    let cfg = match selection_for(state_path, blocklists_dir, state_lock.is_some()) {
        Ok(cfg) => cfg,
        Err(e) => return SessionBlocklistResult::Error(e),
    };
    match crate::blocklist::reload_from_config_in(&cfg, blocklists_dir, "scheduler-configure") {
        crate::blocklist::ReloadOutcome::Applied => {}
        crate::blocklist::ReloadOutcome::PendingMissing { missing } => {
            info!(
                "blocklist configure: {missing} selected database(s) not downloaded yet; previous snapshot stays live until the next refresh"
            );
        }
        crate::blocklist::ReloadOutcome::KeptPrevious { open_failed } => {
            return SessionBlocklistResult::Error(BlocklistError::Config(format!(
                "blocklist reload kept previous snapshot because {open_failed} database(s) failed to open"
            )));
        }
    }

    let mut guard = slot().lock().unwrap_or_else(|p| p.into_inner());
    match guard.as_mut() {
        Some(existing) => {
            existing.state_path = state_path.to_path_buf();
            existing.blocklists_dir = blocklists_dir.to_path_buf();
        }
        None => {
            *guard = Some(SchedulerState {
                state_path: state_path.to_path_buf(),
                blocklists_dir: blocklists_dir.to_path_buf(),
                handle: None,
            });
        }
    }
    SessionBlocklistResult::Ok
}

/// Rebuilds the live `MultiCategoryDb` from the `blocklist` fragment of
/// `state_path`, with the locks, admission and fallback of
/// [`configure_from_state`].
pub(crate) fn reload_from_state(
    state_path: &Path,
    blocklists_dir: &Path,
    expected_session: u64,
) -> SessionBlocklistResult {
    let Some(admitted) = crate::session_admission(expected_session) else {
        return SessionBlocklistResult::SessionRetired;
    };
    let state_lock = match acquire_host_state_lock(state_path, "reload") {
        Ok(guard) => guard,
        Err(e) => return SessionBlocklistResult::Error(e),
    };
    #[cfg(test)]
    pause_before_commit_for_test();
    let _commit = downloader::commit_guard();
    let _publish = crate::blocklist::publish_lock();
    if !still_admitted_locked(expected_session, admitted) {
        return SessionBlocklistResult::SessionRetired;
    }
    let cfg = match selection_for(state_path, blocklists_dir, state_lock.is_some()) {
        Ok(cfg) => cfg,
        Err(e) => return SessionBlocklistResult::Error(e),
    };
    let outcome = crate::blocklist::reload_from_config_in(&cfg, blocklists_dir, "ffi-reload");
    match outcome {
        crate::blocklist::ReloadOutcome::Applied => {}
        crate::blocklist::ReloadOutcome::PendingMissing { missing } => log::info!(
            "blocklist reload: {missing} selected database(s) not downloaded yet; previous snapshot stays live until the next refresh"
        ),
        crate::blocklist::ReloadOutcome::KeptPrevious { open_failed } => log::error!(
            "blocklist reload kept previous snapshot because {open_failed} database(s) failed to open"
        ),
    }
    if outcome.accepted() {
        SessionBlocklistResult::Ok
    } else {
        SessionBlocklistResult::Error(BlocklistError::Config(
            "blocklist reload failed to apply snapshot".into(),
        ))
    }
}

/// Spawns the refresh loop on the active session runtime for `expected_session`.
/// Validates `expected_session`, selects its bound `SessionScope`, and installs
/// `state.handle` atomically under `LIVE_GENERATION -> SCHEDULER` so a delayed
/// call from a retired session can never hijack or block a newer session.
pub(crate) fn start_for_session(expected_session: u64) -> Result<(), BlocklistError> {
    if expected_session == 0 {
        return Err(BlocklistError::Config(
            "blocklist scheduler requires a running resolver session".into(),
        ));
    }

    #[cfg(test)]
    {
        let hook = TEST_START_BEFORE_LOCK_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some((entered_tx, resume_rx)) = hook {
            let _ = entered_tx.send(());
            let _ = resume_rx.recv();
        }
    }

    // The host log callback runs synchronously, and a resolver stop takes
    // these locks on its deadline, so failures are logged after they drop.
    let result = start_for_session_locked(expected_session);
    if let Err(StartFailure::RefreshOff(err)) = &result {
        log::error!(
            "blocklist scheduler not started, periodic refresh is off: {}",
            err
        );
    }
    result.map_err(StartFailure::into_error)
}

enum StartFailure {
    Rejected(BlocklistError),
    /// The session is live but its periodic refresh could not start.
    RefreshOff(BlocklistError),
}

impl StartFailure {
    fn into_error(self) -> BlocklistError {
        match self {
            Self::Rejected(e) | Self::RefreshOff(e) => e,
        }
    }
}

fn start_for_session_locked(expected_session: u64) -> Result<(), StartFailure> {
    let live_guard = LIVE_GENERATION.lock().unwrap_or_else(|p| p.into_inner());
    let mut guard = slot().lock().unwrap_or_else(|p| p.into_inner());

    if !crate::is_serving_session(expected_session) {
        return Err(StartFailure::Rejected(BlocklistError::Config(
            "blocklist scheduler session retired".into(),
        )));
    }
    let Some(generation) = live_guard
        .as_ref()
        .filter(|g| g.id == expected_session && g.is_current())
        .cloned()
    else {
        return Err(StartFailure::Rejected(BlocklistError::Config(
            "blocklist scheduler session retired".into(),
        )));
    };
    let Some(scope) = crate::runtime::active_scope_for_session(expected_session) else {
        return Err(StartFailure::Rejected(BlocklistError::Config(
            "blocklist scheduler session runtime unavailable".into(),
        )));
    };
    let Some(state) = guard.as_mut() else {
        return Err(StartFailure::RefreshOff(BlocklistError::Config(
            "blocklist scheduler not configured — call configure() first".into(),
        )));
    };

    if state
        .handle
        .as_ref()
        .is_some_and(|h| h.handle.is_finished())
    {
        state.handle = None;
    }

    if let Some(existing) = state.handle.as_ref() {
        if existing.session_id == expected_session {
            return Ok(());
        }
        if existing.session_id > expected_session {
            return Err(StartFailure::Rejected(BlocklistError::Config(
                "blocklist scheduler owned by newer session".into(),
            )));
        }
        if let Some(old) = state.handle.take() {
            old.handle.abort();
        }
    }

    let state_path = state.state_path.clone();
    let blocklists_dir_clone = state.blocklists_dir.clone();
    let handle = match scope.spawn(async move {
        refresh_tick(&state_path, &blocklists_dir_clone, &generation).await;
        loop {
            tokio::time::sleep(TICK_INTERVAL + refresh_jitter()).await;
            if !generation.is_current() {
                break;
            }
            refresh_tick(&state_path, &blocklists_dir_clone, &generation).await;
        }
    }) {
        Ok(h) => h,
        Err(e) => return Err(StartFailure::RefreshOff(BlocklistError::Config(e))),
    };

    state.handle = Some(SchedulerHandle {
        session_id: expected_session,
        handle,
    });
    Ok(())
}

/// Runs an immediate blocklist refresh for `expected_session` inside the active
/// `SessionScope` and waits on a channel until it finishes or the session shuts down.
/// Frozen ABI contract:
/// - `expected_session == 0` OR lifecycle is `Stopped (0)`: always returns `Err` (`-1`).
/// - `expected_session > 0` and lifecycle is `Draining`, `Initializing`, or
///   `Serving(other != expected_session)`: returns `Ok(ForcedRefresh::SessionRetired)` (`3`).
/// - `expected_session > 0` and `Serving(expected_session)`: checks scheduler config
///   under `LIVE_GENERATION -> SCHEDULER` together with lifecycle state
///   (`None` while still `Serving(expected_session)` -> `Err` / `-1`), captures
///   the matching session scope, and runs inline.
pub(crate) fn force_update_for_session(
    expected_session: u64,
) -> Result<ForcedRefresh, BlocklistError> {
    if expected_session == 0 {
        return Err(BlocklistError::Config(
            "blocklist force_update requires a running resolver session".into(),
        ));
    }

    match crate::lifecycle_snapshot() {
        crate::SessionLifecycleSnapshot::Stopped => {
            return Err(BlocklistError::Config(
                "blocklist force_update called while resolver is stopped".into(),
            ));
        }
        crate::SessionLifecycleSnapshot::Serving(cur) if cur == expected_session => {}
        crate::SessionLifecycleSnapshot::Initializing(_)
        | crate::SessionLifecycleSnapshot::Draining(_)
        | crate::SessionLifecycleSnapshot::Serving(_) => {
            return Ok(ForcedRefresh::SessionRetired);
        }
    }

    let (generation, state_path, blocklists_dir) = {
        let live_guard = LIVE_GENERATION.lock().unwrap_or_else(|p| p.into_inner());
        let sched_guard = slot().lock().unwrap_or_else(|p| p.into_inner());

        match crate::lifecycle_snapshot() {
            crate::SessionLifecycleSnapshot::Stopped => {
                return Err(BlocklistError::Config(
                    "blocklist force_update called while resolver is stopped".into(),
                ));
            }
            crate::SessionLifecycleSnapshot::Serving(cur) if cur == expected_session => {}
            crate::SessionLifecycleSnapshot::Initializing(_)
            | crate::SessionLifecycleSnapshot::Draining(_)
            | crate::SessionLifecycleSnapshot::Serving(_) => {
                return Ok(ForcedRefresh::SessionRetired);
            }
        }

        let Some(generation) = live_guard
            .as_ref()
            .filter(|g| g.id == expected_session && g.is_current())
            .cloned()
        else {
            return match crate::lifecycle_snapshot() {
                crate::SessionLifecycleSnapshot::Stopped => Err(BlocklistError::Config(
                    "blocklist force_update called while resolver is stopped".into(),
                )),
                _ => Ok(ForcedRefresh::SessionRetired),
            };
        };

        let Some(s) = sched_guard.as_ref() else {
            return match crate::lifecycle_snapshot() {
                crate::SessionLifecycleSnapshot::Stopped => Err(BlocklistError::Config(
                    "blocklist force_update called while resolver is stopped".into(),
                )),
                crate::SessionLifecycleSnapshot::Serving(cur) if cur == expected_session => Err(
                    BlocklistError::Config("blocklist scheduler not configured".into()),
                ),
                crate::SessionLifecycleSnapshot::Initializing(_)
                | crate::SessionLifecycleSnapshot::Draining(_)
                | crate::SessionLifecycleSnapshot::Serving(_) => Ok(ForcedRefresh::SessionRetired),
            };
        };

        (generation, s.state_path.clone(), s.blocklists_dir.clone())
    };

    let Some(scope) = crate::runtime::active_scope_for_session(expected_session) else {
        return Ok(ForcedRefresh::SessionRetired);
    };

    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let gen_for_task = generation.clone();
    if scope
        .spawn(async move {
            let result = force_refresh_inline(&state_path, &blocklists_dir, &gen_for_task).await;
            let _ = tx.send(result);
        })
        .is_err()
    {
        return Ok(ForcedRefresh::SessionRetired);
    }

    match rx.recv() {
        Ok(result) => result,
        Err(_) => Ok(ForcedRefresh::SessionRetired),
    }
}

#[cfg(test)]
pub(crate) fn has_scheduler_slot_for_test() -> bool {
    slot().lock().unwrap_or_else(|p| p.into_inner()).is_some()
}

async fn force_refresh_inline(
    state_path: &Path,
    blocklists_dir: &Path,
    generation: &Generation,
) -> Result<ForcedRefresh, BlocklistError> {
    let _refresh_guard = refresh_lock().lock().await;
    if !generation.is_current() {
        return Ok(ForcedRefresh::SessionRetired);
    }
    let reports = downloader::refresh_all(blocklists_dir, generation).await;
    if !generation.is_current() {
        return Ok(ForcedRefresh::SessionRetired);
    }
    let outcome = conclude_forced_refresh(state_path, blocklists_dir, &reports, generation).await?;
    // Stamped before the reply, so "Update Now" answers after the time it
    // reports is persisted.
    if outcome == (ForcedRefresh::Refreshed { changed: true }) {
        record_refresh_completion(state_path, generation, "scheduler-force").await;
    }
    Ok(outcome)
}

async fn conclude_forced_refresh(
    state_path: &Path,
    blocklists_dir: &Path,
    reports: &[downloader::UpdateReport],
    generation: &Generation,
) -> Result<ForcedRefresh, BlocklistError> {
    let changed = reports.iter().any(|r| r.changed);
    let errors = reports.iter().filter(|r| r.error.is_some()).count();
    let state_path = state_path.to_path_buf();
    let blocklists_dir = blocklists_dir.to_path_buf();
    let report_summaries: Vec<(String, Option<PathBuf>, Option<String>)> = reports
        .iter()
        .map(|r| (r.filename.clone(), r.db_path.clone(), r.error.clone()))
        .collect();
    let gen_clone = generation.clone();

    tokio::task::spawn_blocking(move || {
        // Freshness: reading settings, translating, resolving `.current`,
        // reloading, and checking coverage all happen inside
        // `state.json.lock -> commit_guard -> BLOCKLIST_PUBLISH_LOCK ->
        // generation.is_current()`.
        let _state_lock = match acquire_state_lock_for(&state_path, &gen_clone) {
            Ok(guard) => guard,
            Err(WorkerLockError::Retired) => return Ok(ForcedRefresh::SessionRetired),
            Err(WorkerLockError::Failed(error)) => return Err(error),
        };
        let _commit = downloader::commit_guard();
        let _publish = crate::blocklist::publish_lock();
        if !gen_clone.is_current() {
            info!(
                "blocklist scheduler-force: reload skipped; generation {} retired",
                gen_clone
            );
            return Ok(ForcedRefresh::SessionRetired);
        }

        let translated = state_source::load_from_state(&state_path, &blocklists_dir)?;
        let full_tif_gen = translated.full_tif_generation;

        if should_reload_after_refresh(changed, full_tif_gen) {
            let outcome = crate::blocklist::reload_from_config_in(
                &translated.config,
                &blocklists_dir,
                "scheduler-force",
            );
            let selection_loaded = crate::blocklist::live_snapshot_covers(&translated.config);
            validate_post_refresh_outcome(outcome, selection_loaded)?;
            if let Some(retired) = retired_full_tif_cleanup_path(
                errors,
                full_tif_gen,
                outcome,
                translated.retired_full_tif_path.as_deref(),
            ) {
                if let Err(error) = remove_retired_full_tif(&blocklists_dir, retired)
                {
                    warn!(
                        "blocklist scheduler-force: failed to remove retired Full TIF database {}: {}",
                        retired.display(),
                        error
                    );
                }
            }
        }

        let selected_errors: Vec<String> = report_summaries
            .iter()
            .filter(|(_, db_path, _)| {
                db_path
                    .as_ref()
                    .is_none_or(|path| translated.selected_base_paths.contains(path))
            })
            .filter_map(|(filename, _, err)| err.as_ref().map(|e| format!("[{filename}] {e}")))
            .collect();

        let full_tif_absent = full_tif_gen == settings::FullTifGeneration::FakeOnly;
        if full_tif_absent || !crate::blocklist::live_snapshot_covers(&translated.config) {
            return Err(BlocklistError::Config(format!(
                "selected blocklist database(s) are not loaded after the refresh: {}",
                selected_errors.join("; ")
            )));
        }

        if errors > selected_errors.len() {
            info!(
                "blocklist scheduler-force: {} list(s) outside the selection failed to refresh",
                errors - selected_errors.len()
            );
        }
        if selected_errors.is_empty() {
            Ok(ForcedRefresh::Refreshed { changed })
        } else {
            warn!(
                "blocklist scheduler-force: selected list(s) keep their previous database: {}",
                selected_errors.join("; ")
            );
            Ok(ForcedRefresh::LoadedStale)
        }
    })
    .await
    .map_err(|error| BlocklistError::Config(format!("blocklist reload task failed: {error}")))?
}

fn validate_post_refresh_outcome(
    outcome: crate::blocklist::ReloadOutcome,
    selection_loaded: bool,
) -> Result<(), BlocklistError> {
    match outcome {
        crate::blocklist::ReloadOutcome::Applied if !selection_loaded => Err(
            BlocklistError::Config(
                "blocklist reload published a snapshot without every selected database".into(),
            ),
        ),
        crate::blocklist::ReloadOutcome::Applied => Ok(()),
        crate::blocklist::ReloadOutcome::PendingMissing { missing } => Err(BlocklistError::Config(
            format!(
                "blocklist reload kept previous snapshot because {missing} database(s) are still not downloaded after a refresh"
            ),
        )),
        crate::blocklist::ReloadOutcome::KeptPrevious { open_failed } => Err(
            BlocklistError::Config(format!(
                "blocklist reload kept previous snapshot because {open_failed} database(s) failed to open"
            )),
        ),
    }
}

/// Aborts the periodic scheduler loop task without waiting for `commit_guard()`.
/// Returns whether a running task was aborted. It does not log: a resolver stop
/// calls it under `LIFECYCLE_LOCK` and logs the outcome once that lock drops.
#[must_use]
pub(crate) fn abort_scheduler_task() -> bool {
    let mut guard = slot().lock().unwrap_or_else(|p| p.into_inner());
    guard
        .take()
        .and_then(|prev| prev.handle)
        .map(|h| h.handle.abort())
        .is_some()
}

/// The line a stop logs once it released its locks, after aborting the task.
pub(crate) fn log_scheduler_stopped(aborted: bool) {
    if aborted {
        info!("blocklist scheduler stopped");
    }
}

fn clear_retired_handle_locked(retired_session: u64) {
    let mut sched = slot().lock().unwrap_or_else(|p| p.into_inner());
    if let Some(state) = sched.as_mut() {
        if state
            .handle
            .as_ref()
            .is_some_and(|h| h.session_id == retired_session)
        {
            if let Some(old) = state.handle.take() {
                old.handle.abort();
            }
        }
    }
}

/// Attempts to retire the live generation within `deadline` using `TimedCommitGuard`.
/// Returns `true` if retired, `false` if `commit_guard` remained held past `deadline`.
pub(crate) fn try_retire_generation_until(deadline: Instant) -> bool {
    let Some(_commit) = downloader::try_commit_guard_until(deadline) else {
        return false;
    };
    let mut guard = LIVE_GENERATION.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(generation) = guard.take() {
        let retired_id = generation.id();
        generation.retire();
        clear_retired_handle_locked(retired_id);
    }
    true
}

/// Stop the scheduler synchronously. Idempotent.
pub fn stop() {
    retire_generation();
    log_scheduler_stopped(abort_scheduler_task());
}

/// Retires under the publication guard so the retirement is atomic with respect
/// to the commit and live-reload paths: a closure that already passed its
/// generation check finishes its writes first, and one that has not reached the
/// check yet finds the generation gone. Lock order is the commit guard, then
/// `LIVE_GENERATION`. No path holds `LIVE_GENERATION` while taking the commit
/// guard.
pub(crate) fn retire_generation() {
    let _commit = downloader::commit_guard();
    let mut guard = LIVE_GENERATION.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(generation) = guard.take() {
        let retired_id = generation.id();
        generation.retire();
        clear_retired_handle_locked(retired_id);
    }
}

/// One periodic refresh driven by the scheduler loop. Errors are logged and
/// never escape, because the loop must keep running across transient failures.
async fn refresh_tick(state_path: &Path, blocklists_dir: &Path, generation: &Generation) {
    let _refresh_guard = refresh_lock().lock().await;
    if !generation.is_current() {
        return;
    }
    let reports = downloader::refresh_all(blocklists_dir, generation).await;
    if !generation.is_current() {
        return;
    }
    let changed = reports.iter().any(|r| r.changed);
    let errors = reports.iter().filter(|r| r.error.is_some()).count();
    info!(
        "blocklist scheduler: refresh complete total={} changed={} errors={}",
        reports.len(),
        reports.iter().filter(|r| r.changed).count(),
        errors
    );
    let reload_applied = match apply_post_refresh(
        state_path,
        blocklists_dir,
        changed,
        errors,
        "scheduler-tick",
        generation,
    )
    .await
    {
        Ok(applied) => applied,
        Err(error) => {
            warn!("blocklist scheduler: post-refresh apply failed: {}", error);
            false
        }
    };

    if reload_applied
        && should_emit_refresh_completed(changed, errors, true)
        && generation.is_current()
    {
        record_refresh_completion(state_path, generation, "scheduler-tick").await;
    }
}

/// What [`stamp_last_updated_if_current`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StampResult {
    Written,
    /// The fragment already held this `last_updated`.
    Unchanged,
    /// The generation that completed the refresh retired first.
    StaleGeneration,
    /// A later completion was stamped first.
    Superseded,
    /// `state.json` holds nothing this build may stamp: no usable fragment,
    /// a newer schema, a file above its limits.
    Refused(String),
    /// The lock or the write failed.
    Failed(String),
}

/// The sequence number of a refresh that just completed, taken before its
/// stamp waits for any lock.
pub(crate) fn next_refresh_completion_seq() -> u64 {
    REFRESH_COMPLETION_SEQ.fetch_add(1, Ordering::AcqRel) + 1
}

/// Now, as a `CFAbsoluteTime`, the clock Swift's `Date` persists.
pub(crate) fn cf_absolute_time_now() -> f64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |elapsed| elapsed.as_secs_f64());
    unix - CF_ABSOLUTE_TIME_EPOCH
}

/// The only writer of `last_updated`: stamps `cf_time` on the persisted
/// fragment when the refresh `seq` of `generation` completed, keeping every
/// other member and key as written.
///
/// Order: `state.json.lock` (the wait ends once `generation` retires), then
/// `commit_guard`, then `generation.is_current()`, then `seq` newer than the
/// last stamped one, then the write. A retirement lands under `commit_guard`,
/// so no stamp of a retired generation is written after it.
pub(crate) fn stamp_last_updated_if_current(
    state_path: &Path,
    generation: &Generation,
    seq: u64,
    cf_time: f64,
) -> StampResult {
    use macdns_config::blocklist::{stamp_last_updated, MutateOutcome, MutateRefusal};

    let _state_lock = match acquire_state_lock_for(state_path, generation) {
        Ok(guard) => guard,
        Err(WorkerLockError::Retired) => return StampResult::StaleGeneration,
        Err(WorkerLockError::Failed(error)) => return StampResult::Failed(error.to_string()),
    };
    let _commit = downloader::commit_guard();
    if !generation.is_current() {
        return StampResult::StaleGeneration;
    }
    if seq <= LAST_STAMPED_SEQ.load(Ordering::Acquire) {
        return StampResult::Superseded;
    }
    let result = match stamp_last_updated(state_path, cf_time, cf_absolute_time_now()) {
        MutateOutcome::Written { .. } => StampResult::Written,
        MutateOutcome::Unchanged { .. } => StampResult::Unchanged,
        MutateOutcome::Refused(MutateRefusal::Io(reason)) => return StampResult::Failed(reason),
        MutateOutcome::Refused(refusal) => return StampResult::Refused(format!("{refusal:?}")),
    };
    LAST_STAMPED_SEQ.store(seq, Ordering::Release);
    result
}

/// [`stamp_last_updated_if_current`] for a refresh of the live generation
/// completing now, at `cf_time`. `None` when no generation is live.
#[cfg(feature = "test-hooks")]
pub(crate) fn stamp_refresh_for_active_session(
    state_path: &Path,
    cf_time: f64,
) -> Option<StampResult> {
    let generation = LIVE_GENERATION
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_ref()
        .filter(|g| g.is_current())
        .cloned()?;
    let seq = next_refresh_completion_seq();
    Some(stamp_last_updated_if_current(
        state_path,
        &generation,
        seq,
        cf_time,
    ))
}

/// What [`run_admitted_state_mutation`] did.
#[derive(Debug)]
pub(crate) enum AdmittedMutation<T> {
    Ran(T),
    SessionRetired,
    LockFailed(String),
}

/// Runs `mutation` of `state_path` only while `expected_session` is admitted
/// as [`configure_from_state`] admits it, holding `state.json.lock` and then
/// `commit_guard` across it: the session cannot retire, and a stopped
/// resolver cannot start, while the mutation writes.
pub(crate) fn run_admitted_state_mutation<T>(
    state_path: &Path,
    expected_session: u64,
    mutation: impl FnOnce() -> T,
) -> AdmittedMutation<T> {
    let Some(admitted) = crate::session_admission(expected_session) else {
        return AdmittedMutation::SessionRetired;
    };
    let _state_lock = match acquire_state_lock(state_path) {
        Ok(guard) => guard,
        Err(error) => return AdmittedMutation::LockFailed(error.to_string()),
    };
    let _commit = downloader::commit_guard();
    if !still_admitted_locked(expected_session, admitted) {
        return AdmittedMutation::SessionRetired;
    }
    AdmittedMutation::Ran(mutation())
}

/// Stamps a refresh of `generation` that completed just now, off the async
/// worker because the stamp may wait for `state.json.lock`.
async fn record_refresh_completion(state_path: &Path, generation: &Generation, label: &str) {
    let seq = next_refresh_completion_seq();
    let cf_time = cf_absolute_time_now();
    let state_path = state_path.to_path_buf();
    let stamp_generation = generation.clone();
    let result = tokio::task::spawn_blocking(move || {
        stamp_last_updated_if_current(&state_path, &stamp_generation, seq, cf_time)
    })
    .await;
    match result {
        Ok(
            StampResult::Written
            | StampResult::Unchanged
            | StampResult::StaleGeneration
            | StampResult::Superseded,
        ) => {}
        Ok(StampResult::Refused(reason)) => {
            warn!("blocklist {label}: refresh time not recorded, state.json refused it: {reason}");
        }
        Ok(StampResult::Failed(reason)) => {
            warn!("blocklist {label}: refresh time not recorded: {reason}");
        }
        Err(error) => warn!("blocklist {label}: refresh time not recorded: {error}"),
    }
}

/// Returns `Ok(true)` if the refresh applied for a live generation, `Ok(false)`
/// if the generation retired before applying, or `Err` on reload/config failure.
async fn apply_post_refresh(
    state_path: &Path,
    blocklists_dir: &Path,
    changed: bool,
    source_errors: usize,
    reload_source: &'static str,
    scheduler_generation: &Generation,
) -> Result<bool, BlocklistError> {
    let state_path = state_path.to_path_buf();
    let blocklists_dir = blocklists_dir.to_path_buf();
    let reload_generation = scheduler_generation.clone();
    tokio::task::spawn_blocking(move || {
        // Freshness: reading settings, translating, resolving `.current`, and
        // swapping the live snapshot all happen inside
        // `state.json.lock -> commit_guard -> BLOCKLIST_PUBLISH_LOCK ->
        // generation.is_current()`.
        let _state_lock = match acquire_state_lock_for(&state_path, &reload_generation) {
            Ok(guard) => guard,
            Err(WorkerLockError::Retired) => return Ok(false),
            Err(WorkerLockError::Failed(error)) => return Err(error),
        };
        let _commit = downloader::commit_guard();
        let _publish = crate::blocklist::publish_lock();
        if !reload_generation.is_current() {
            info!(
                "blocklist {reload_source}: reload skipped; generation {reload_generation} retired"
            );
            return Ok(false);
        }

        let translated = state_source::load_from_state(&state_path, &blocklists_dir)?;
        let generation = translated.full_tif_generation;
        if !should_reload_after_refresh(changed, generation) {
            return Ok(true);
        }

        let outcome = crate::blocklist::reload_from_config_in(
            &translated.config,
            &blocklists_dir,
            reload_source,
        );
        let selection_loaded = crate::blocklist::live_snapshot_covers(&translated.config);
        validate_post_refresh_outcome(outcome, selection_loaded)?;

        if let Some(retired) = retired_full_tif_cleanup_path(
            source_errors,
            generation,
            outcome,
            translated.retired_full_tif_path.as_deref(),
        ) {
            if let Err(error) = remove_retired_full_tif(&blocklists_dir, retired) {
                warn!(
                    "blocklist {}: failed to remove retired Full TIF database {}: {}",
                    reload_source,
                    retired.display(),
                    error
                );
            }
        }
        Ok(true)
    })
    .await
    .map_err(|error| BlocklistError::Config(format!("blocklist reload task failed: {error}")))?
}

/// Removes the retired Full TIF database `retired`, which translation put
/// under `blocklists_dir`. Every directory from `blocklists_dir` down is
/// opened without following symlinks, so a symlink anywhere in that chain
/// deletes nothing outside it.
fn remove_retired_full_tif(blocklists_dir: &Path, retired: &Path) -> Result<(), BlocklistError> {
    let outside = || {
        BlocklistError::Containment(format!(
            "retired Full TIF database {} is not under {}",
            retired.display(),
            blocklists_dir.display()
        ))
    };
    let relative = retired
        .strip_prefix(blocklists_dir)
        .map_err(|_| outside())?;
    let name = relative.file_name().ok_or_else(outside)?;
    let root = crate::lmdb::containment::open_trusted_blocklists_root(blocklists_dir, false)?;
    let dir = match relative.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(parent) => root.descend(parent, false)?,
        None => root,
    };
    crate::lmdb::paths::remove_stable_db_and_current_version_in(&dir, name)
}

fn should_reload_after_refresh(changed: bool, generation: settings::FullTifGeneration) -> bool {
    changed || generation.migration_pending()
}

fn retired_full_tif_cleanup_path(
    source_errors: usize,
    generation: settings::FullTifGeneration,
    outcome: crate::blocklist::ReloadOutcome,
    retired_full_tif_path: Option<&Path>,
) -> Option<&Path> {
    if source_errors == 0
        && generation.migration_pending()
        && outcome == crate::blocklist::ReloadOutcome::Applied
    {
        retired_full_tif_path
    } else {
        None
    }
}

fn should_emit_refresh_completed(changed: bool, errors: usize, reload_ok: bool) -> bool {
    changed && errors == 0 && reload_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// The `state.json` holding the selection of the `blocklist_settings.json`
    /// a test wrote with [`write_settings`], written beside it. These tests
    /// predate the fragment as the scheduler's source and keep writing the
    /// projection, whose `db_base_path` is always the `blocklists_dir` they
    /// pass.
    fn state_for(settings_path: &Path) -> PathBuf {
        let projection: serde_json::Value =
            serde_json::from_slice(&std::fs::read(settings_path).unwrap()).unwrap();
        let state_path = settings_path.with_extension("state.json");
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "blocklist": {
                    "enabled": projection["enabled"],
                    "categories": projection["categories"]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        state_path
    }

    fn configure_stopped_in(
        settings_path: &Path,
        blocklists_dir: &Path,
    ) -> Result<(), BlocklistError> {
        match configure_from_state(&state_for(settings_path), blocklists_dir, 0) {
            SessionBlocklistResult::Ok => Ok(()),
            SessionBlocklistResult::SessionRetired => {
                Err(BlocklistError::Config("session retired".into()))
            }
            SessionBlocklistResult::Error(e) => Err(e),
        }
    }

    #[test]
    fn refresh_callback_requires_changed_files_and_clean_reload() {
        assert!(should_emit_refresh_completed(true, 0, true));
        assert!(!should_emit_refresh_completed(false, 0, true));
        assert!(!should_emit_refresh_completed(true, 1, true));
        assert!(!should_emit_refresh_completed(true, 0, false));
    }

    #[test]
    fn post_refresh_reload_includes_pending_migration() {
        use settings::FullTifGeneration::*;

        assert!(should_reload_after_refresh(true, NotSelected));
        assert!(should_reload_after_refresh(
            false,
            Split {
                retired_stable_present: true
            }
        ));
        assert!(!should_reload_after_refresh(
            false,
            Split {
                retired_stable_present: false
            }
        ));
        assert!(!should_reload_after_refresh(false, Legacy));
        assert!(!should_reload_after_refresh(false, FakeOnly));
    }

    #[test]
    fn retired_tif_cleanup_path_requires_clean_refresh_and_applied_split() {
        let pending = settings::FullTifGeneration::Split {
            retired_stable_present: true,
        };
        let retired = Path::new("/blocklists/malware_security_tif.db");

        assert_eq!(
            retired_full_tif_cleanup_path(
                0,
                pending,
                crate::blocklist::ReloadOutcome::Applied,
                Some(retired)
            ),
            Some(retired)
        );
        assert_eq!(
            retired_full_tif_cleanup_path(
                1,
                pending,
                crate::blocklist::ReloadOutcome::Applied,
                Some(retired)
            ),
            None
        );
        assert_eq!(
            retired_full_tif_cleanup_path(
                0,
                pending,
                crate::blocklist::ReloadOutcome::KeptPrevious { open_failed: 1 },
                Some(retired)
            ),
            None
        );
        assert_eq!(
            retired_full_tif_cleanup_path(
                0,
                pending,
                crate::blocklist::ReloadOutcome::Applied,
                None
            ),
            None
        );
        for generation in [
            settings::FullTifGeneration::NotSelected,
            settings::FullTifGeneration::FakeOnly,
            settings::FullTifGeneration::Legacy,
            settings::FullTifGeneration::Split {
                retired_stable_present: false,
            },
        ] {
            assert_eq!(
                retired_full_tif_cleanup_path(
                    0,
                    generation,
                    crate::blocklist::ReloadOutcome::Applied,
                    Some(retired)
                ),
                None
            );
        }
    }

    fn publish_test_db(base_path: &Path, digest: &str) -> PathBuf {
        let versioned_path = crate::lmdb::paths::versioned_db_path(base_path, digest);
        drop(crate::lmdb::BlocklistDb::open_for_write(&versioned_path).unwrap());
        crate::lmdb::paths::publish_current_db_path(base_path, &versioned_path).unwrap();
        versioned_path
    }

    #[test]
    fn retired_cleanup_path_uses_configured_subdirectory() {
        let temp = TempDir::new().unwrap();
        let effective_dir = temp.path().join("configured");
        std::fs::create_dir_all(&effective_dir).unwrap();

        let retired = effective_dir.join("malware_security_tif.db");
        publish_test_db(&retired, "123456789abcdef0123456789abcdef0");
        publish_test_db(
            &effective_dir.join("malware_security_tif-1.db"),
            "23456789abcdef0123456789abcdef01",
        );
        publish_test_db(
            &effective_dir.join("malware_security_tif-2.db"),
            "3456789abcdef0123456789abcdef012",
        );

        let root_sentinel = temp.path().join("malware_security_tif.db");
        publish_test_db(&root_sentinel, "456789abcdef0123456789abcdef0123");
        let settings_path = temp.path().join("blocklist_settings.json");
        std::fs::write(
            &settings_path,
            serde_json::json!({
                "version": 1,
                "enabled": true,
                "db_base_path": effective_dir,
                "categories": [{
                    "name": "Malware & Security Ultimate",
                    "identifier": "malware_security",
                    "level": "tif",
                    "action": "nxdomain",
                    "enabled": true
                }]
            })
            .to_string(),
        )
        .unwrap();

        let translated =
            settings::load_config_with_generation(&settings_path, temp.path()).unwrap();
        let cleanup_path = retired_full_tif_cleanup_path(
            0,
            translated.full_tif_generation,
            crate::blocklist::ReloadOutcome::Applied,
            translated.retired_full_tif_path.as_deref(),
        );

        assert_eq!(cleanup_path, Some(retired.as_path()));
        assert_ne!(cleanup_path, Some(root_sentinel.as_path()));
    }

    fn write_settings(path: &Path, db_base_path: &Path, identifier: &str, level: &str) {
        std::fs::write(
            path,
            serde_json::json!({
                "version": 1,
                "enabled": true,
                "db_base_path": db_base_path,
                "categories": [{
                    "name": identifier,
                    "identifier": identifier,
                    "level": level,
                    "action": "nxdomain",
                    "enabled": true
                }]
            })
            .to_string(),
        )
        .unwrap();
    }

    #[test]
    fn configure_accepts_missing_selected_db_as_pending() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let published = publish_test_db(
            &dir.join("ads_trackers_normal.db"),
            "0123456789abcdef0123456789abcdef",
        );

        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_trackers", "normal");
        configure_stopped_in(&settings_path, &dir).expect("published category must configure");
        assert_eq!(crate::blocklist::live_database_count(), 1);

        // A category whose database was never downloaded.
        let pending_path = dir.join("blocklist_settings_pending.json");
        write_settings(&pending_path, &dir, "gambling", "normal");
        configure_stopped_in(&pending_path, &dir)
            .expect("a not-yet-downloaded category must not fail configure");
        assert_eq!(
            crate::blocklist::live_database_count(),
            1,
            "the previous snapshot must stay live while the download is pending"
        );

        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    #[test]
    fn force_update_without_configure_errors() {
        let _state_guard = crate::state::test_lock();
        crate::dns_shutdown(1);
        stop();
        assert_eq!(crate::dns_init(0), 1);
        let gen = crate::dns_current_session_generation();
        assert!(gen > 0);
        let res = force_update_for_session(gen);
        assert!(res.is_err(), "force_update without configure must error");
        assert!(
            res.unwrap_err().to_string().contains("not configured"),
            "missing configuration on active session must report not configured"
        );
        assert_eq!(crate::dns_shutdown(1), 1);
    }

    #[test]
    fn force_update_for_session_zero_errors() {
        let _state_guard = crate::state::test_lock();
        crate::dns_shutdown(1);
        stop();
        let res = force_update_for_session(0);
        assert!(res.is_err(), "force_update with session 0 must error");
    }

    #[test]
    fn stop_retires_the_generation_in_flight_work_carries() {
        let _state_guard = crate::state::test_lock();
        activate_session(77);
        let generation = live_generation_matching(77).expect("activated generation");

        stop();

        assert!(!generation.is_current());
    }

    /// Retiring outside the publication guard leaves an interleaving open: an
    /// old closure passes `is_current()`, the retirement lands, and the closure
    /// publishes anyway. The retirement has to wait for the guard.
    #[test]
    fn retiring_a_generation_waits_for_the_publication_guard() {
        let _state_guard = crate::state::test_lock();
        activate_session(88);
        // Guard first: with it held nothing can retire, so the generation read
        // next is guaranteed to still be live when the assertions run.
        let commit = downloader::commit_guard();
        let generation = live_generation_matching(88).expect("activated generation");
        let (done, retired) = std::sync::mpsc::channel();

        let retire = std::thread::spawn(move || {
            retire_generation();
            let _ = done.send(());
        });

        assert!(
            retired.recv_timeout(Duration::from_millis(200)).is_err(),
            "a retirement must not land while a publication holds the guard"
        );
        assert!(generation.is_current());

        drop(commit);

        retired
            .recv_timeout(Duration::from_secs(5))
            .expect("the retirement must land once the publication releases the guard");
        retire.join().unwrap();
        assert!(!generation.is_current());
    }

    /// The live reload shares the same split: checking the generation and then
    /// swapping the snapshot without the publication guard lets a retired
    /// generation hot-reload over the snapshot the live one published.
    #[test]
    fn live_reload_waits_for_the_publication_guard() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let ads = publish_test_db(
            &dir.join("ads_trackers_normal.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let gambling = publish_test_db(
            &dir.join("gambling_normal.db"),
            "fedcba9876543210fedcba9876543210",
        );

        let one_category = dir.join("blocklist_settings.json");
        write_settings(&one_category, &dir, "ads_trackers", "normal");
        configure_stopped_in(&one_category, &dir).expect("published category must configure");
        assert_eq!(crate::blocklist::live_database_count(), 1);

        let two_categories = dir.join("blocklist_settings_two.json");
        std::fs::write(
            &two_categories,
            serde_json::json!({
                "version": 1,
                "enabled": true,
                "db_base_path": dir,
                "categories": [
                    {
                        "name": "ads_trackers",
                        "identifier": "ads_trackers",
                        "level": "normal",
                        "action": "nxdomain",
                        "enabled": true
                    },
                    {
                        "name": "gambling",
                        "identifier": "gambling",
                        "level": "normal",
                        "action": "nxdomain",
                        "enabled": true
                    }
                ]
            })
            .to_string(),
        )
        .unwrap();

        let retired = Generation::for_test();
        retired.retire();
        run_post_refresh(&two_categories, &dir, &retired).expect("a retired reload must not fail");
        assert_eq!(
            crate::blocklist::live_database_count(),
            1,
            "a retired generation must not swap the live snapshot"
        );

        // Stands in for a publication that already passed its generation check.
        let commit = downloader::commit_guard();
        let live = Generation::for_test();
        let settings_for_thread = two_categories.clone();
        let dir_for_thread = dir.clone();
        let (done, reloaded) = std::sync::mpsc::channel();
        let reload = std::thread::spawn(move || {
            run_post_refresh(&settings_for_thread, &dir_for_thread, &live)
                .expect("the live reload must succeed");
            let _ = done.send(());
        });

        assert!(
            reloaded.recv_timeout(Duration::from_millis(200)).is_err(),
            "a live reload must not swap the snapshot while a publication holds the guard"
        );
        assert_eq!(crate::blocklist::live_database_count(), 1);

        drop(commit);

        reloaded
            .recv_timeout(Duration::from_secs(10))
            .expect("the live reload must proceed once the guard is released");
        reload.join().unwrap();
        assert_eq!(crate::blocklist::live_database_count(), 2);

        stop();
        crate::blocklist::reset_for_tests(&[&ads, &gambling]);
    }

    /// Drives `apply_post_refresh` on a private runtime so the caller can hold a
    /// synchronous guard while it runs.
    fn run_post_refresh(
        settings_path: &Path,
        blocklists_dir: &Path,
        generation: &Generation,
    ) -> Result<bool, BlocklistError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(apply_post_refresh(
                &state_for(settings_path),
                blocklists_dir,
                /* changed */ true,
                0,
                "test-reload",
                generation,
            ))
    }

    /// With nothing live before it, a reload publishes whatever opened and
    /// reports `Applied`. A refresh that leaves a selected list without a
    /// database must still fail.
    #[test]
    fn post_refresh_reload_fails_when_nothing_was_live_and_a_selected_list_is_missing() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_tracking", "multi");

        let outcome = run_post_refresh(&settings_path, &dir, &Generation::for_test());

        assert!(
            outcome.is_err(),
            "a selected list with no database must fail the refresh: {outcome:?}"
        );

        stop();
        crate::blocklist::reset_for_tests(&[]);
    }

    fn report(db_path: &Path, error: Option<&str>) -> downloader::UpdateReport {
        downloader::UpdateReport {
            filename: db_path.display().to_string(),
            db_path: Some(db_path.to_path_buf()),
            changed: false,
            error: error.map(str::to_string),
        }
    }

    /// Drives the part of a forced refresh that runs after the downloads, with
    /// the download reports a test chooses.
    fn conclude_forced(
        settings_path: &Path,
        blocklists_dir: &Path,
        reports: &[downloader::UpdateReport],
    ) -> Result<ForcedRefresh, BlocklistError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(conclude_forced_refresh(
                &state_for(settings_path),
                blocklists_dir,
                reports,
                &Generation::for_test(),
            ))
    }

    #[test]
    fn forced_refresh_ignores_a_failure_in_a_list_that_is_not_selected() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let selected = dir.join("ads_tracking_multi.db");
        let published = publish_test_db(&selected, "0123456789abcdef0123456789abcdef");
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_tracking", "multi");
        configure_stopped_in(&settings_path, &dir).expect("published category must configure");

        let outcome = conclude_forced(
            &settings_path,
            &dir,
            &[
                report(&selected, None),
                report(&dir.join("gambling_gambling.db"), Some("timeout")),
            ],
        );

        assert_eq!(
            outcome.expect("a list nobody selected must not fail the refresh"),
            ForcedRefresh::Refreshed { changed: false }
        );
        assert_eq!(crate::blocklist::live_database_count(), 1);

        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    #[test]
    fn forced_refresh_reports_a_selected_list_that_failed_but_is_loaded_as_stale() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let selected = dir.join("ads_tracking_multi.db");
        let published = publish_test_db(&selected, "0123456789abcdef0123456789abcdef");
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_tracking", "multi");
        configure_stopped_in(&settings_path, &dir).expect("published category must configure");

        let outcome = conclude_forced(&settings_path, &dir, &[report(&selected, Some("timeout"))]);

        assert_eq!(
            outcome.expect("a loaded list must not fail the refresh"),
            ForcedRefresh::LoadedStale
        );
        assert_eq!(crate::blocklist::live_database_count(), 1);

        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    #[test]
    fn forced_refresh_treats_an_unattributed_failure_as_a_selected_one() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let published = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_tracking", "multi");
        configure_stopped_in(&settings_path, &dir).expect("published category must configure");

        let unattributed = downloader::UpdateReport {
            filename: "<panicked>".into(),
            db_path: None,
            changed: false,
            error: Some("task panicked".into()),
        };
        let outcome = conclude_forced(&settings_path, &dir, &[unattributed]);

        assert_eq!(outcome.unwrap(), ForcedRefresh::LoadedStale);

        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    #[test]
    fn forced_refresh_fails_when_a_selected_list_was_never_downloaded() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let selected = dir.join("ads_tracking_multi.db");
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_tracking", "multi");
        configure_stopped_in(&settings_path, &dir).expect("a pending category must configure");

        let outcome = conclude_forced(&settings_path, &dir, &[report(&selected, Some("timeout"))]);

        assert!(
            outcome.is_err(),
            "a selected list with no database must fail: {outcome:?}"
        );
        assert_eq!(crate::blocklist::live_database_count(), 0);

        stop();
        crate::blocklist::reset_for_tests(&[]);
    }

    #[test]
    fn forced_refresh_fails_when_the_new_selection_is_not_what_is_loaded() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let published = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_tracking", "multi");
        configure_stopped_in(&settings_path, &dir).expect("published category must configure");

        let next_level = dir.join("ads_tracking_pro.db");
        write_settings(&settings_path, &dir, "ads_tracking", "pro");
        configure_stopped_in(&settings_path, &dir).expect("a pending level must configure");

        let outcome = conclude_forced(
            &settings_path,
            &dir,
            &[report(&next_level, Some("timeout"))],
        );

        assert!(
            outcome.is_err(),
            "a selection that is not loaded must fail: {outcome:?}"
        );
        assert_eq!(
            crate::blocklist::live_database_count(),
            1,
            "the previous selection keeps filtering"
        );

        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    #[test]
    fn forced_refresh_fails_when_full_tif_has_only_its_fake_list() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let fake = publish_test_db(
            &dir.join("malware_security_fake.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "malware_security", "tif");
        configure_stopped_in(&settings_path, &dir).expect("the fake list must configure");
        assert_eq!(crate::blocklist::live_database_count(), 1);

        let outcome = conclude_forced(
            &settings_path,
            &dir,
            &[report(
                &dir.join("malware_security_tif-1.db"),
                Some("timeout"),
            )],
        );

        assert!(
            outcome.is_err(),
            "Ultimate without its TIF parts must fail: {outcome:?}"
        );

        stop();
        crate::blocklist::reset_for_tests(&[&fake]);
    }

    #[test]
    fn start_without_configure_errors() {
        let _state_guard = crate::state::test_lock();
        crate::dns_shutdown(1);
        stop();
        assert_eq!(crate::dns_init(0), 1);
        let gen = crate::dns_current_session_generation();
        assert!(gen > 0);
        let res = start_for_session(gen);
        assert!(res.is_err(), "start without configure must error");
        assert!(
            res.unwrap_err().to_string().contains("not configured"),
            "missing configuration on active session must report not configured"
        );
        assert_eq!(crate::dns_shutdown(1), 1);
    }

    #[test]
    fn start_for_session_zero_errors() {
        let _state_guard = crate::state::test_lock();
        crate::dns_shutdown(1);
        stop();
        let res = start_for_session(0);
        assert!(res.is_err(), "start with session 0 must error");
    }

    #[test]
    fn delayed_start_for_session_cannot_hijack_or_block_restarted_session() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().to_path_buf();
        let published = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let settings_path = dir.join("blocklist_settings.json");
        write_settings(&settings_path, &dir, "ads_tracking", "multi");

        assert_eq!(crate::dns_init(0), 1);
        let gen1 = crate::dns_current_session_generation();
        assert!(gen1 > 0);
        assert!(matches!(
            configure_from_state(&state_for(&settings_path), &dir, gen1),
            SessionBlocklistResult::Ok
        ));

        // Pause a delayed `start_for_session(gen1)` before it acquires locks,
        // then restart the session to `gen2` and configure `gen2`.
        let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        *TEST_START_BEFORE_LOCK_HOOK
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));

        let delayed = std::thread::spawn(move || start_for_session(gen1));
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("delayed start_for_session must reach hook");

        assert_eq!(crate::dns_shutdown(1), 1);
        assert_eq!(crate::dns_init(0), 1);
        let gen2 = crate::dns_current_session_generation();
        assert!(gen2 > gen1);
        assert!(matches!(
            configure_from_state(&state_for(&settings_path), &dir, gen2),
            SessionBlocklistResult::Ok
        ));

        // Resume the stale `start_for_session(gen1)` call: it must be rejected
        // and must NOT install a handle into gen2's scheduler slot.
        let _ = resume_tx.send(());
        let delayed_res = delayed.join().unwrap();
        assert!(
            delayed_res.is_err(),
            "delayed start_for_session(G) must fail after restart to G+1"
        );
        {
            let guard = slot().lock().unwrap_or_else(|p| p.into_inner());
            assert!(
                guard.as_ref().and_then(|s| s.handle.as_ref()).is_none(),
                "stale start_for_session(G) must not install a handle into G+1"
            );
        }

        // Now gen2's own `start_for_session(gen2)` must succeed and own the slot.
        assert!(
            start_for_session(gen2).is_ok(),
            "start_for_session(G+1) must succeed cleanly"
        );
        {
            let guard = slot().lock().unwrap_or_else(|p| p.into_inner());
            let installed = guard
                .as_ref()
                .and_then(|s| s.handle.as_ref())
                .expect("G+1 handle must be installed");
            assert_eq!(installed.session_id, gen2);
        }

        assert_eq!(crate::dns_shutdown(1), 1);
        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    /// `expected_session == 0` targets the stopped resolver. A call made while
    /// a stop drains must answer `3` (session retired) even when it reaches the
    /// commit guard only after the drain published `Stopped`, and it must
    /// publish nothing.
    #[test]
    fn stopped_session_calls_made_while_draining_are_retired_and_publish_nothing() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        for configure in [true, false] {
            crate::dns_shutdown(1);
            stop();
            crate::blocklist::reset_for_tests(&[]);

            let temp = TempDir::new().unwrap();
            let dir = temp.path().to_path_buf();
            let published = publish_test_db(
                &dir.join("ads_tracking_multi.db"),
                "0123456789abcdef0123456789abcdef",
            );
            let settings_path = dir.join("blocklist_settings.json");
            write_settings(&settings_path, &dir, "ads_tracking", "multi");
            let state_path = state_for(&settings_path);

            assert_eq!(crate::dns_init(0), 1);
            let commit = downloader::commit_guard();
            // The held commit guard keeps the stop from retiring the
            // generation, so it hands the drain to its finalizer.
            assert_eq!(crate::dns_shutdown_with_timeout(1, 50), 0);
            assert_eq!(crate::dns_lifecycle_state(), 2);

            let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
            let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
            *TEST_SESSION_CALL_BEFORE_COMMIT_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = Some((entered_tx, resume_rx));
            let state_c = std::ffi::CString::new(state_path.to_str().unwrap()).unwrap();
            let dir_c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
            let call = std::thread::spawn(move || {
                // SAFETY: both pointers are NUL-terminated and outlive the call.
                unsafe {
                    if configure {
                        crate::dns_configure_blocklist_from_state(
                            state_c.as_ptr(),
                            dir_c.as_ptr(),
                            0,
                        )
                    } else {
                        crate::dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0)
                    }
                }
            });
            // A call admitted on the wrong classification reaches the hook
            // and then waits for the commit guard past the drain.
            let _ = entered_rx.recv_timeout(Duration::from_millis(300));
            drop(commit);
            assert_eq!(crate::dns_wait_until_stopped(5_000), 1);
            let _ = resume_tx.send(());
            let rc = call.join().unwrap();
            *TEST_SESSION_CALL_BEFORE_COMMIT_HOOK
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;

            let name = if configure { "configure" } else { "reload" };
            assert_eq!(rc, 3, "{name} made while draining must answer 3");
            assert_eq!(
                crate::blocklist::live_database_count(),
                0,
                "{name} made while draining published a snapshot"
            );
            assert!(
                !has_scheduler_slot_for_test(),
                "{name} made while draining stored scheduler paths"
            );

            stop();
            crate::blocklist::reset_for_tests(&[&published]);
        }
    }

    /// The on-disk layout an older build reads after a downgrade. It mirrors
    /// `Sources/Shared/PathResolver.swift` of that build and stays local to
    /// this test, so it outlives the resolver's own path helpers.
    struct LegacyLayout {
        macdns_base: String,
        blocklists: String,
        allowlist_db: String,
        blocklist_settings: String,
    }

    fn legacy_layout(home: &str) -> LegacyLayout {
        let macdns_base = format!("{home}/Library/Application Support/MacDNS");
        let blocklists = format!("{macdns_base}/blocklists");
        LegacyLayout {
            allowlist_db: format!("{blocklists}/allowlist.db"),
            blocklist_settings: format!("{macdns_base}/blocklist_settings.json"),
            macdns_base,
            blocklists,
        }
    }

    /// The `blocklist` fragment of `state.json` read with the grammar of
    /// Swift's `BlocklistSettingsTransactionPolicy.persisted`: every key is
    /// required except `last_updated`, booleans are JSON booleans, and unknown
    /// keys are ignored.
    fn decode_fragment_like_swift(
        fragment: &serde_json::Value,
        db_base_path: &str,
    ) -> categories::MacdnsBlocklistSettings {
        #[derive(serde::Deserialize)]
        struct Fragment {
            enabled: bool,
            categories: Vec<Category>,
            #[serde(default)]
            #[allow(dead_code)]
            last_updated: Option<f64>,
        }
        #[derive(serde::Deserialize)]
        struct Category {
            name: String,
            identifier: String,
            level: String,
            action: String,
            enabled: bool,
        }
        let decoded: Fragment =
            serde_json::from_value(fragment.clone()).expect("fragment uses the Swift grammar");
        categories::MacdnsBlocklistSettings {
            version: categories::SCHEMA_VERSION,
            enabled: decoded.enabled,
            db_base_path: db_base_path.to_string(),
            categories: decoded
                .categories
                .into_iter()
                .map(|c| categories::MacdnsCategoryConfig {
                    name: c.name,
                    identifier: c.identifier,
                    level: c.level,
                    action: c.action,
                    enabled: c.enabled,
                })
                .collect(),
        }
    }

    /// After a downgrade the older build finds the layout it expects and
    /// feeds its scheduler `blocklist_settings.json`, the projection the
    /// Agent wrote from the `state.json` fragment with `db_base_path` added.
    /// Both must give the scheduler the same config.
    #[test]
    fn downgrade_layout_and_fragment_feed_the_legacy_scheduler() {
        let home = "/tmp/testhome";
        assert_eq!(
            legacy_layout(home).macdns_base,
            "/tmp/testhome/Library/Application Support/MacDNS"
        );
        assert_eq!(
            legacy_layout(home).blocklists,
            "/tmp/testhome/Library/Application Support/MacDNS/blocklists"
        );
        assert_eq!(
            legacy_layout(home).allowlist_db,
            "/tmp/testhome/Library/Application Support/MacDNS/blocklists/allowlist.db"
        );
        assert_eq!(
            legacy_layout(home).blocklist_settings,
            "/tmp/testhome/Library/Application Support/MacDNS/blocklist_settings.json"
        );

        let temp = TempDir::new().unwrap();
        let layout = legacy_layout(temp.path().to_str().unwrap());
        let blocklists = PathBuf::from(&layout.blocklists);
        std::fs::create_dir_all(&blocklists).unwrap();
        let published = publish_test_db(
            &blocklists.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );

        let fragment = serde_json::json!({
            "enabled": true,
            "categories": [
                {
                    "name": "Ads & Tracking Normal",
                    "identifier": "ads_tracking",
                    "level": "multi",
                    "action": "nxdomain",
                    "enabled": true
                },
                {
                    "name": "Gambling Pro",
                    "identifier": "gambling",
                    "level": "gambling",
                    "action": "null",
                    "enabled": true
                },
                {
                    "name": "Adult Content",
                    "identifier": "adult",
                    "level": "nsfw",
                    "action": "null",
                    "enabled": false
                }
            ],
            "last_updated": 786_000_000.5
        });
        let state_path = PathBuf::from(&layout.macdns_base).join("state.json");
        std::fs::write(
            &state_path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "configRevision": 7,
                "isEnabled": true,
                "blocklist": fragment
            }))
            .unwrap(),
        )
        .unwrap();

        // The projection as `JSONCoding.encoder` writes `BlocklistSettings`.
        let mut projection = fragment.clone();
        projection["db_base_path"] = serde_json::Value::String(layout.blocklists.clone());
        let settings_path = PathBuf::from(&layout.blocklist_settings);
        std::fs::write(
            &settings_path,
            serde_json::to_vec_pretty(&projection).unwrap(),
        )
        .unwrap();
        let from_projection = settings::load_config(&settings_path, &blocklists).unwrap();

        let state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&state_path).unwrap()).unwrap();
        let decoded = decode_fragment_like_swift(&state["blocklist"], &layout.blocklists);
        let from_fragment = settings::translate(&decoded, &blocklists).unwrap();

        assert_eq!(
            serde_json::to_value(&from_fragment).unwrap(),
            serde_json::to_value(&from_projection).unwrap()
        );
        let entries: Vec<_> = from_projection
            .blocklists
            .iter()
            .map(|e| (e.tag.as_str(), e.db_path.clone(), e.action))
            .collect();
        assert!(from_projection.enabled);
        assert_eq!(
            entries,
            vec![
                (
                    "ads_tracking",
                    published.clone(),
                    crate::lmdb::BlockAction::Nxdomain
                ),
                (
                    "gambling",
                    blocklists.join("gambling_gambling.db"),
                    crate::lmdb::BlockAction::Null
                ),
            ],
            "enabled categories resolve through `.current`, a pending one keeps its stable path, a disabled one is left out"
        );
    }

    fn tree_listing(dir: &Path) -> Vec<PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(next) = stack.pop() {
            for entry in std::fs::read_dir(&next).unwrap() {
                let path = entry.unwrap().path();
                if std::fs::symlink_metadata(&path).unwrap().is_dir() {
                    stack.push(path.clone());
                }
                out.push(path);
            }
        }
        out.sort();
        out
    }

    // ---- `state.json` as the blocklist source (Fatia 1D) ------------------

    fn category_value(identifier: &str, level: &str, enabled: bool) -> serde_json::Value {
        serde_json::json!({
            "name": identifier,
            "identifier": identifier,
            "level": level,
            "action": "null",
            "enabled": enabled
        })
    }

    fn write_state(path: &Path, revision: i64, categories: &[serde_json::Value]) {
        std::fs::write(
            path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "configRevision": revision,
                "isEnabled": true,
                "blocklist": {"enabled": true, "categories": categories}
            }))
            .unwrap(),
        )
        .unwrap();
    }

    fn read_state(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// Holds `state.json.lock` on its own thread, the way a `saveFullConfig`
    /// holds it on the Agent's thread, until the returned sender is used or
    /// dropped.
    fn hold_state_lock(
        state_path: &Path,
    ) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let path = state_path.to_path_buf();
        let holder = std::thread::spawn(move || {
            let guard = file_lock::acquire(&path).expect("test lock");
            held_tx.send(()).unwrap();
            let _ = release_rx.recv();
            drop(guard);
        });
        held_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        (release_tx, holder)
    }

    fn run_state_post_refresh(
        state_path: &Path,
        blocklists_dir: &Path,
        generation: &Generation,
    ) -> Result<bool, BlocklistError> {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(apply_post_refresh(
                state_path,
                blocklists_dir,
                /* changed */ true,
                0,
                "test-reload",
                generation,
            ))
    }

    /// Replaces `refresh_callback_emits_registered_host_signal`: Rust is the
    /// only writer of `last_updated`. The stamp keeps every other member of
    /// the fragment, unknown ones included, and every other key of the file,
    /// moves the revision by one, and is written only for a current
    /// generation.
    #[test]
    fn refresh_completion_stamps_last_updated_preserving_edits_and_generation() {
        let _state_guard = crate::state::test_lock();
        let temp = TempDir::new().unwrap();
        let state = temp.path().join("state.json");
        std::fs::write(
            &state,
            serde_json::to_vec_pretty(&serde_json::json!({
                "configRevision": 4,
                "queryHistoryRetentionDays": 7,
                "futureKey": {"kept": [1, 2.50]},
                "blocklist": {
                    "enabled": true,
                    "categories": [category_value("ads_tracking", "multi", true)],
                    "future_member": {"kept": true},
                    "last_updated": 1.5
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let before = read_state(&state);

        let live = Generation::for_test();
        let seq = next_refresh_completion_seq();
        assert_eq!(
            stamp_last_updated_if_current(&state, &live, seq, 800_000_000.25),
            StampResult::Written
        );

        let after = read_state(&state);
        assert_eq!(after["configRevision"], serde_json::json!(5));
        assert_eq!(
            after["blocklist"]["last_updated"].as_f64(),
            Some(800_000_000.25)
        );
        let mut expected = before.clone();
        expected["configRevision"] = after["configRevision"].clone();
        expected["blocklist"]["last_updated"] = after["blocklist"]["last_updated"].clone();
        expected["timestamp"] = after["timestamp"].clone();
        expected["schemaVersion"] = serde_json::json!(1);
        assert_eq!(after, expected, "the stamp changed more than last_updated");
        let stamped_at = after["timestamp"].as_f64().unwrap();
        assert!(
            (stamped_at - cf_absolute_time_now()).abs() < 60.0,
            "the file timestamp is a CFAbsoluteTime: {stamped_at}"
        );

        let retired = Generation::for_test();
        retired.retire();
        assert_eq!(
            stamp_last_updated_if_current(&state, &retired, next_refresh_completion_seq(), 9.0),
            StampResult::StaleGeneration
        );
        assert_eq!(read_state(&state), after);
    }

    /// Q10: a completion taken earlier (T1) whose stamp reaches the locks
    /// after a later one (T2) never moves `last_updated` back.
    #[test]
    fn a_delayed_earlier_refresh_stamp_never_overwrites_a_later_one() {
        let _state_guard = crate::state::test_lock();
        let temp = TempDir::new().unwrap();
        let state = temp.path().join("state.json");
        write_state(&state, 1, &[category_value("ads_tracking", "multi", true)]);
        let live = Generation::for_test();

        let t1 = next_refresh_completion_seq();
        let t2 = next_refresh_completion_seq();
        assert_eq!(
            stamp_last_updated_if_current(&state, &live, t2, 2_000.0),
            StampResult::Written
        );
        let after_t2 = std::fs::read(&state).unwrap();

        assert_eq!(
            stamp_last_updated_if_current(&state, &live, t1, 1_000.0),
            StampResult::Superseded
        );
        assert_eq!(std::fs::read(&state).unwrap(), after_t2);
        assert_eq!(
            read_state(&state)["blocklist"]["last_updated"].as_f64(),
            Some(2_000.0)
        );
    }

    #[test]
    fn a_retired_generation_is_never_stamped() {
        let _state_guard = crate::state::test_lock();
        let temp = TempDir::new().unwrap();
        let state = temp.path().join("state.json");
        write_state(&state, 1, &[category_value("ads_tracking", "multi", true)]);
        let before = std::fs::read(&state).unwrap();

        let generation = Generation::for_test();
        let seq = next_refresh_completion_seq();
        generation.retire();

        assert_eq!(
            stamp_last_updated_if_current(&state, &generation, seq, 5_000.0),
            StampResult::StaleGeneration
        );
        assert_eq!(std::fs::read(&state).unwrap(), before);
    }

    /// A stamp never writes the default profile over a fragment it cannot
    /// use.
    #[test]
    fn a_stamp_refuses_a_state_without_a_usable_fragment() {
        let _state_guard = crate::state::test_lock();
        let temp = TempDir::new().unwrap();
        let state = temp.path().join("state.json");
        std::fs::write(
            &state,
            r#"{"configRevision":1,"blocklist":{"enabled":"yes"}}"#,
        )
        .unwrap();
        let before = std::fs::read(&state).unwrap();

        let result = stamp_last_updated_if_current(
            &state,
            &Generation::for_test(),
            next_refresh_completion_seq(),
            5_000.0,
        );

        assert!(matches!(result, StampResult::Refused(_)), "{result:?}");
        assert_eq!(std::fs::read(&state).unwrap(), before);
    }

    /// R11-H4: a `saveFullConfig` bounce holds `state.json.lock` while its
    /// stop retires the generation. A refresh worker waiting for that lock
    /// gives up as soon as the generation retires, within the poll interval,
    /// writes nothing and never holds `commit_guard` while it waits, so the
    /// retirement itself never blocks on the worker.
    #[test]
    fn a_worker_waiting_for_the_state_lock_is_cancelled_by_retirement() {
        let _state_guard = crate::state::test_lock();
        let temp = TempDir::new().unwrap();
        let state = temp.path().join("state.json");
        write_state(&state, 1, &[category_value("ads_tracking", "multi", true)]);
        let before = std::fs::read(&state).unwrap();

        for stamp in [true, false] {
            let (release, holder) = hold_state_lock(&state);
            let generation = Generation::for_test();
            let worker_generation = generation.clone();
            let worker_state = state.clone();
            let worker_dir = temp.path().to_path_buf();
            let (done_tx, done_rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let outcome = if stamp {
                    format!(
                        "{:?}",
                        stamp_last_updated_if_current(
                            &worker_state,
                            &worker_generation,
                            next_refresh_completion_seq(),
                            7_000.0,
                        )
                    )
                } else {
                    format!(
                        "{:?}",
                        run_state_post_refresh(&worker_state, &worker_dir, &worker_generation)
                            .map_err(|e| e.to_string())
                    )
                };
                let _ = done_tx.send(outcome);
            });

            assert!(
                done_rx.recv_timeout(Duration::from_millis(150)).is_err(),
                "the worker must wait while the lock is held"
            );
            // The worker holds no commit guard while it waits.
            let commit =
                downloader::try_commit_guard_until(Instant::now() + Duration::from_secs(1))
                    .expect("a waiting worker must not hold commit_guard");
            let retired_at = Instant::now();
            generation.retire();
            drop(commit);

            let outcome = done_rx
                .recv_timeout(Duration::from_secs(2))
                .expect("retirement must cancel the wait");
            let waited = retired_at.elapsed();
            assert!(
                waited < Duration::from_millis(200),
                "cancellation took {waited:?}"
            );
            let expected = if stamp {
                "StaleGeneration"
            } else {
                "Ok(false)"
            };
            assert_eq!(outcome, expected);
            worker.join().unwrap();
            release.send(()).unwrap();
            holder.join().unwrap();
            assert_eq!(
                std::fs::read(&state).unwrap(),
                before,
                "no write, no rollback"
            );
        }
    }

    /// R11-H4 end to end: a stop of the live session while another thread
    /// holds `state.json.lock` and the session's refresh worker waits for it
    /// finishes inside its budget, and the worker publishes nothing.
    #[test]
    fn a_stop_finishes_while_a_refresh_worker_waits_for_the_state_lock() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        let ads = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let gambling = publish_test_db(
            &dir.join("gambling_gambling.db"),
            "fedcba9876543210fedcba9876543210",
        );
        let state = temp.path().join("state.json");
        write_state(&state, 1, &[category_value("ads_tracking", "multi", true)]);

        assert_eq!(crate::dns_init(0), 1);
        let gen = crate::dns_current_session_generation();
        assert!(matches!(
            configure_from_state(&state, &dir, gen),
            SessionBlocklistResult::Ok
        ));
        assert_eq!(crate::blocklist::live_database_count(), 1);
        let live = live_generation_matching(gen).expect("live generation");

        let (release, holder) = hold_state_lock(&state);
        // The bounce's edit, which the stopped worker must never publish.
        write_state(
            &state,
            2,
            &[
                category_value("ads_tracking", "multi", true),
                category_value("gambling", "gambling", true),
            ],
        );
        let worker_state = state.clone();
        let worker_dir = dir.clone();
        let worker = std::thread::spawn(move || {
            run_state_post_refresh(&worker_state, &worker_dir, &live).map_err(|e| e.to_string())
        });
        std::thread::sleep(Duration::from_millis(100));

        let started = Instant::now();
        assert_eq!(crate::dns_shutdown_with_timeout(1, 2_000), 1);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(worker.join().unwrap(), Ok(false));
        assert_eq!(
            crate::blocklist::live_database_count(),
            1,
            "a retired worker published the bounce's selection"
        );
        release.send(()).unwrap();
        holder.join().unwrap();

        stop();
        crate::blocklist::reset_for_tests(&[&ads, &gambling]);
    }

    /// Edit B commits under `state.json.lock` while a refresh of selection A
    /// waits for it. The refresh reads `state.json` inside the guard, so B
    /// governs the reload, the coverage check and the reply.
    #[test]
    fn a_refresh_interleaved_with_edit_b_in_state_json_keeps_selection_b_live() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        let db_a = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let db_b = publish_test_db(
            &dir.join("gambling_gambling.db"),
            "fedcba9876543210fedcba9876543210",
        );
        let state = temp.path().join("state.json");
        write_state(&state, 1, &[category_value("ads_tracking", "multi", true)]);
        assert!(matches!(
            configure_from_state(&state, &dir, 0),
            SessionBlocklistResult::Ok
        ));

        let (release, holder) = hold_state_lock(&state);
        let live = Generation::for_test();
        let refresh_state = state.clone();
        let refresh_dir = dir.clone();
        let refresh = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(conclude_forced_refresh(
                    &refresh_state,
                    &refresh_dir,
                    &[downloader::UpdateReport {
                        filename: "multi".into(),
                        db_path: Some(refresh_dir.join("ads_tracking_multi.db")),
                        changed: true,
                        error: None,
                    }],
                    &live,
                ))
        });
        write_state(&state, 2, &[category_value("gambling", "gambling", true)]);
        release.send(()).unwrap();
        holder.join().unwrap();

        let outcome = refresh.join().unwrap().expect("the refresh reloads B");
        assert_eq!(outcome, ForcedRefresh::Refreshed { changed: true });
        let cfg_b = state_source::load_from_state(&state, &dir).unwrap().config;
        assert!(crate::blocklist::live_snapshot_covers(&cfg_b));
        assert_eq!(crate::blocklist::live_database_count(), 1);
        let cfg_a = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![crate::lmdb::BlocklistEntry {
                name: "ads_tracking".into(),
                tag: "ads_tracking".into(),
                db_path: db_a.clone(),
                action: crate::lmdb::BlockAction::Null,
            }],
        };
        assert!(!crate::blocklist::live_snapshot_covers(&cfg_a));

        stop();
        crate::blocklist::reset_for_tests(&[&db_a, &db_b]);
    }

    /// Q4: `configure` and `reload` from a `state.json` this build cannot use
    /// answer `1`, filter with the default profile and leave the file as it
    /// was.
    #[test]
    fn an_unusable_state_configures_the_default_profile_and_writes_nothing() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        let ads = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let state = temp.path().join("state.json");
        std::fs::write(
            &state,
            serde_json::json!({
                "schemaVersion": 2,
                "blocklist": {"enabled": false, "categories": []}
            })
            .to_string(),
        )
        .unwrap();
        let before = std::fs::read(&state).unwrap();
        let state_c = std::ffi::CString::new(state.to_str().unwrap()).unwrap();
        let dir_c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();

        // SAFETY: both pointers are NUL-terminated and outlive the calls.
        unsafe {
            assert_eq!(
                crate::dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
                1
            );
            assert_eq!(
                crate::dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
                1
            );
        }
        assert_eq!(
            crate::blocklist::live_database_count(),
            1,
            "the default profile selects ads_tracking multi"
        );
        assert_eq!(std::fs::read(&state).unwrap(), before);
        assert!(!temp.path().join("blocklist_settings.json").exists());

        stop();
        crate::blocklist::reset_for_tests(&[&ads]);
    }

    /// Q4 for a `state.json.lock` the disk refuses: a `state.json` that is a
    /// directory, or a support directory that cannot hold the lock file.
    /// `configure` and `reload` answer `1` with the default profile, never
    /// read the selection and create nothing beside `state.json`.
    #[test]
    fn an_unlockable_state_configures_the_default_profile_and_writes_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        type Prepare = fn(&Path);
        let mut cases: Vec<(&str, Prepare)> =
            vec![("state.json is a directory", |support: &Path| {
                std::fs::create_dir(support.join("state.json")).unwrap()
            })];
        // Root opens the lock file in a mode 0500 directory.
        if !is_root() {
            cases.push(("unwritable support directory", |support: &Path| {
                write_state(
                    &support.join("state.json"),
                    1,
                    &[category_value("social", "social", true)],
                );
                std::fs::set_permissions(support, std::fs::Permissions::from_mode(0o500)).unwrap();
            }));
        }

        for (name, prepare) in cases {
            let temp = TempDir::new().unwrap();
            let dir = temp.path().join("blocklists");
            std::fs::create_dir_all(&dir).unwrap();
            let ads = publish_test_db(
                &dir.join("ads_tracking_multi.db"),
                "0123456789abcdef0123456789abcdef",
            );
            // Outside the default profile: live only if state.json was read.
            let social = publish_test_db(
                &dir.join("social_social.db"),
                "fedcba9876543210fedcba9876543210",
            );
            let support = temp.path().join("support");
            std::fs::create_dir(&support).unwrap();
            prepare(&support);
            let before = tree_listing(&support);
            let state_c =
                std::ffi::CString::new(support.join("state.json").to_str().unwrap()).unwrap();
            let dir_c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();

            // SAFETY: both pointers are NUL-terminated and outlive the calls.
            let rcs = unsafe {
                [
                    crate::dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
                    crate::dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
                ]
            };
            let live_count = crate::blocklist::live_database_count();
            // The default profile's only published list is ads_tracking.
            let mut default_ads = state_source::default_profile(&dir).unwrap().config;
            default_ads
                .blocklists
                .retain(|entry| entry.tag == "ads_tracking");
            let ads_live = crate::blocklist::live_snapshot_covers(&default_ads);
            let _ = std::fs::set_permissions(&support, std::fs::Permissions::from_mode(0o700));

            assert_eq!(rcs, [1, 1], "{name}");
            assert_eq!(live_count, 1, "{name}: social_social is not live");
            assert!(ads_live, "{name}: the default profile is live");
            assert_eq!(
                tree_listing(&support),
                before,
                "{name}: support dir touched"
            );

            stop();
            crate::blocklist::reset_for_tests(&[&ads, &social]);
        }
    }

    /// A state path the lock refuses as an argument is a caller error, not
    /// an unusable `state.json`, and publishes nothing.
    #[test]
    fn an_invalid_state_path_is_an_error() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        let ads = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let state_c = std::ffi::CString::new("relative/state.json").unwrap();
        let dir_c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();

        // SAFETY: both pointers are NUL-terminated and outlive the calls.
        let rcs = unsafe {
            [
                crate::dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
                crate::dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
            ]
        };
        for call in [configure_from_state, reload_from_state] {
            assert!(matches!(
                call(Path::new("relative/state.json"), &dir, 0),
                SessionBlocklistResult::Error(_)
            ));
        }
        assert_eq!(rcs, [0, 0]);
        assert_eq!(crate::blocklist::live_database_count(), 0);

        stop();
        crate::blocklist::reset_for_tests(&[&ads]);
    }

    fn is_root() -> bool {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }

    /// 2A-R2: session `0` is the stopped-resolver path the Agent uses for
    /// saves made while the resolver is off. It loads what is on disk while
    /// `Stopped`, never starts a refresh, answers `3` while a stop drains,
    /// and cannot force an update.
    #[test]
    fn stopped_session_configure_and_reload_from_state_download_nothing() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        let published = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let state = temp.path().join("state.json");
        write_state(
            &state,
            1,
            &[
                category_value("ads_tracking", "multi", true),
                category_value("gambling", "gambling", true),
            ],
        );
        let state_c = std::ffi::CString::new(state.to_str().unwrap()).unwrap();
        let dir_c = std::ffi::CString::new(dir.to_str().unwrap()).unwrap();
        let before = tree_listing(&dir);
        let state_before = std::fs::read(&state).unwrap();

        assert_eq!(crate::dns_init(0), 1);
        let commit = downloader::commit_guard();
        assert_eq!(crate::dns_shutdown_with_timeout(1, 50), 0);
        assert_eq!(crate::dns_lifecycle_state(), 2);
        let (rc_tx, rc_rx) = std::sync::mpsc::channel();
        let (state_ptr, dir_ptr) = (state_c.clone(), dir_c.clone());
        let call = std::thread::spawn(move || {
            for configure in [true, false] {
                // SAFETY: both pointers are NUL-terminated and outlive the call.
                let rc = unsafe {
                    if configure {
                        crate::dns_configure_blocklist_from_state(
                            state_ptr.as_ptr(),
                            dir_ptr.as_ptr(),
                            0,
                        )
                    } else {
                        crate::dns_reload_blocklist_from_state(
                            state_ptr.as_ptr(),
                            dir_ptr.as_ptr(),
                            0,
                        )
                    }
                };
                let _ = rc_tx.send(rc);
            }
        });
        let draining_rcs = [
            rc_rx.recv_timeout(Duration::from_secs(2)),
            rc_rx.recv_timeout(Duration::from_secs(2)),
        ];
        let draining_force = crate::dns_force_blocklist_update_for_session(0);
        let draining_count = crate::blocklist::live_database_count();
        let draining_slot = has_scheduler_slot_for_test();
        drop(commit);
        assert_eq!(crate::dns_wait_until_stopped(5_000), 1);
        call.join().unwrap();
        assert_eq!(draining_rcs, [Ok(3), Ok(3)]);
        assert_eq!(draining_force, -1);
        assert_eq!(draining_count, 0);
        assert!(!draining_slot);

        assert_eq!(crate::dns_lifecycle_state(), 0);
        // SAFETY: both pointers are NUL-terminated and outlive the calls.
        unsafe {
            assert_eq!(
                crate::dns_configure_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
                1
            );
            assert_eq!(crate::blocklist::live_database_count(), 1);
            assert_eq!(
                crate::dns_reload_blocklist_from_state(state_c.as_ptr(), dir_c.as_ptr(), 0),
                1
            );
        }
        assert_eq!(crate::blocklist::live_database_count(), 1);
        assert_eq!(crate::dns_force_blocklist_update_for_session(0), -1);
        assert!(slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .is_some_and(|s| s.handle.is_none()));
        assert_eq!(tree_listing(&dir), before);
        assert_eq!(std::fs::read(&state).unwrap(), state_before);

        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    /// `expected_session > 0` requires that live generation: a retired one
    /// answers `3` and publishes nothing.
    #[test]
    fn configure_from_state_refuses_a_retired_session() {
        let _state_guard = crate::state::test_lock();
        let _guard = crate::blocklist::test_lock();
        crate::dns_shutdown(1);
        stop();
        crate::blocklist::reset_for_tests(&[]);

        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        let published = publish_test_db(
            &dir.join("ads_tracking_multi.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let state = temp.path().join("state.json");
        write_state(&state, 1, &[category_value("ads_tracking", "multi", true)]);

        assert_eq!(crate::dns_init(0), 1);
        let gen1 = crate::dns_current_session_generation();
        assert_eq!(crate::dns_shutdown(1), 1);
        assert_eq!(crate::dns_init(0), 1);
        let gen2 = crate::dns_current_session_generation();
        assert!(gen2 > gen1);

        for call in [configure_from_state, reload_from_state] {
            assert!(matches!(
                call(&state, &dir, gen1),
                SessionBlocklistResult::SessionRetired
            ));
        }
        assert_eq!(crate::blocklist::live_database_count(), 0);
        assert!(matches!(
            configure_from_state(&state, &dir, gen2),
            SessionBlocklistResult::Ok
        ));
        assert_eq!(crate::blocklist::live_database_count(), 1);

        assert_eq!(crate::dns_shutdown(1), 1);
        stop();
        crate::blocklist::reset_for_tests(&[&published]);
    }

    /// The hook Swift's `BlocklistSettingsTransactionPolicyTests` stamp
    /// through: `1` for the live session, `0` once it stopped.
    #[cfg(feature = "test-hooks")]
    #[test]
    fn the_stamp_hook_writes_only_for_a_live_session() {
        let _state_guard = crate::state::test_lock();
        crate::dns_shutdown(1);
        stop();
        let temp = TempDir::new().unwrap();
        let state = temp.path().join("state.json");
        write_state(&state, 1, &[category_value("ads_tracking", "multi", true)]);
        let state_c = std::ffi::CString::new(state.to_str().unwrap()).unwrap();

        // SAFETY: the pointer is NUL-terminated and outlives the calls.
        unsafe {
            assert_eq!(
                crate::dns_test_blocklist_stamp_refresh_for_active_session(state_c.as_ptr(), 3.0),
                0,
                "no live session"
            );
            assert_eq!(crate::dns_init(0), 1);
            assert_eq!(
                crate::dns_test_blocklist_stamp_refresh_for_active_session(
                    state_c.as_ptr(),
                    786_000_000.5
                ),
                1
            );
            assert_eq!(
                read_state(&state)["blocklist"]["last_updated"].as_f64(),
                Some(786_000_000.5)
            );
            assert_eq!(crate::dns_shutdown(1), 1);
            let stopped = std::fs::read(&state).unwrap();
            assert_eq!(
                crate::dns_test_blocklist_stamp_refresh_for_active_session(state_c.as_ptr(), 9.0),
                0
            );
            assert_eq!(std::fs::read(&state).unwrap(), stopped);
            assert_eq!(
                crate::dns_test_blocklist_stamp_refresh_for_active_session(std::ptr::null(), 9.0),
                -1
            );
        }
    }
}
