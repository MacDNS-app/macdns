// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Hourly cache snapshot.
//!
//! The timer lives on the persistent `process_runtime()`, so it is armed once
//! when the Agent boots and a resolver stop/start never resets it: the first
//! tick fires one hour after `dns_start_maintenance_timer`, and every tick
//! after that one hour later (`MissedTickBehavior::Delay`). A tick that finds
//! the resolver stopped is skipped without a log line.
//!
//! The snapshot itself blocks across iteration, serialization, gzip, write and
//! fsync of a cache that can hold 200 MB, so it runs on the blocking pool, one
//! at a time. A tick that arrives while the previous snapshot still runs is
//! coalesced into it, because a second full snapshot right behind the first
//! would write the same entries and only extend the stall.
//!
//! The in-flight guard here releases when `dns_snapshot_cache` returns, which
//! after its own deadline is well before the abandoned write actually ends.
//! `dns_snapshot_cache` keeps a second, longer-lived single flight
//! (`SnapshotWriterGuard`) for exactly that window and answers a tick arriving
//! inside it with `-3` (busy).

use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};

const TICK_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// Result of one maintenance tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TickOutcome {
    /// The resolver was not serving, so no snapshot was attempted.
    Skipped,
    /// The previous snapshot was still running and this tick was folded into it.
    Coalesced,
    /// `dns_snapshot_cache` wrote this many entries.
    Wrote(c_int),
    /// `dns_snapshot_cache` abandoned the wait on its own deadline (`-2`). The
    /// write continues in the background, so this signals slowness, not loss.
    TimedOut,
    /// A previous writer still owns the resolver's single flight (`-3`).
    Busy,
    /// Any other negative code: no cache path, no state, a superseded epoch or
    /// an I/O error, all logged by `dns_snapshot_cache` itself.
    Failed,
}

/// Maps `dns_snapshot_cache`'s return code onto a tick outcome.
pub(crate) fn cache_snapshot_result(raw: c_int) -> TickOutcome {
    match raw {
        n if n >= 0 => TickOutcome::Wrote(n),
        -2 => TickOutcome::TimedOut,
        -3 => TickOutcome::Busy,
        _ => TickOutcome::Failed,
    }
}

static IN_FLIGHT: AtomicBool = AtomicBool::new(false);

/// Owns the in-flight slot. Releasing on drop means a panicking snapshot can
/// never leave the slot taken and silence every later tick for the rest of the
/// process lifetime.
struct InFlightGuard;

impl InFlightGuard {
    /// The guard exists only after a successful acquisition. Building it
    /// eagerly (`then_some(Self)`) would drop it on a refused acquisition and
    /// clear the slot the running snapshot still owns.
    fn try_acquire() -> Option<Self> {
        if IN_FLIGHT
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            Some(Self)
        } else {
            None
        }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        IN_FLIGHT.store(false, Ordering::Release);
    }
}

/// Runs one tick. The coalescing decision is made synchronously on the caller
/// so a backlog can never build up behind an in-flight snapshot.
pub(crate) fn tick() {
    // Taken before the coalescing decision so it also covers the observer
    // calls this caller makes synchronously (`Coalesced`, `Enqueued`).
    let worker = hooks::WorkerToken::new();
    let Some(guard) = InFlightGuard::try_acquire() else {
        log::warn!("maintenance tick coalesced: previous cache snapshot still running");
        hooks::emit(hooks::Event::Completed, TickOutcome::Coalesced);
        return;
    };
    hooks::emit(hooks::Event::Enqueued, TickOutcome::Skipped);
    // The worker is detached: it reports through the in-flight guard and the
    // hooks, never through the join handle.
    drop(crate::runtime::process_runtime().spawn_blocking(move || {
        // Dropped last, after the `Completed` observer call has returned.
        let _worker = worker;
        let outcome = run(guard);
        hooks::emit(hooks::Event::Completed, outcome);
    }));
}

/// Releases the in-flight guard before returning, so the `Completed` event is
/// only ever observed once the next tick can start a new snapshot.
fn run(guard: InFlightGuard) -> TickOutcome {
    let _guard = guard;
    hooks::wait_on_barrier();
    if !hooks::resolver_running() {
        return TickOutcome::Skipped;
    }
    hooks::emit(hooks::Event::SnapshotEntered, TickOutcome::Skipped);
    cache_snapshot_result(hooks::snapshot_raw_code())
}

/// The hourly timer task. One per process in production (`TIMER`); tests build
/// their own on a paused runtime.
pub(crate) struct MaintenanceTimer {
    task: Mutex<Option<JoinHandle<()>>>,
}

pub(crate) static TIMER: MaintenanceTimer = MaintenanceTimer::new();

impl MaintenanceTimer {
    pub(crate) const fn new() -> Self {
        Self {
            task: Mutex::new(None),
        }
    }

    /// Arms the timer on `handle` with its origin at this call. Idempotent: a
    /// timer that is already armed keeps its origin. Returns whether this call
    /// armed it.
    pub(crate) fn start(&self, handle: &Handle, on_tick: impl Fn() + Send + 'static) -> bool {
        let mut task = self.task.lock().unwrap_or_else(|p| p.into_inner());
        if task.as_ref().is_some_and(|t| !t.is_finished()) {
            return false;
        }
        let first = Instant::now() + TICK_INTERVAL;
        *task = Some(handle.spawn(async move {
            let mut interval = tokio::time::interval_at(first, TICK_INTERVAL);
            interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                interval.tick().await;
                on_tick();
            }
        }));
        true
    }

    /// Disarms the timer. A later `start` arms it again from that call.
    pub(crate) fn stop(&self) {
        if let Some(task) = self.task.lock().unwrap_or_else(|p| p.into_inner()).take() {
            task.abort();
        }
    }

    #[cfg(test)]
    fn task_id(&self) -> Option<tokio::task::Id> {
        self.task
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .filter(|t| !t.is_finished())
            .map(JoinHandle::id)
    }
}

pub(crate) fn start_timer() {
    if TIMER.start(crate::runtime::process_runtime().handle(), tick) {
        log::info!("maintenance timer started (hourly cache snapshot)");
    }
}

pub(crate) fn stop_timer() {
    TIMER.stop();
}

/// Production: no observer, no barrier, the real resolver state and the real
/// snapshot.
#[cfg(not(any(test, feature = "test-hooks")))]
mod hooks {
    use super::TickOutcome;
    use std::os::raw::c_int;

    pub(super) enum Event {
        Enqueued,
        SnapshotEntered,
        Completed,
    }

    #[inline]
    pub(super) fn emit(_event: Event, _outcome: TickOutcome) {}

    #[inline]
    pub(super) fn wait_on_barrier() {}

    pub(super) struct WorkerToken;

    impl WorkerToken {
        #[inline]
        pub(super) fn new() -> Self {
            Self
        }
    }

    pub(super) fn resolver_running() -> bool {
        crate::dns_is_ready() == 1
    }

    pub(super) fn snapshot_raw_code() -> c_int {
        crate::dns_snapshot_cache()
    }
}

/// `test-hooks`: drives the real runner with an observer, an injected backend
/// code, a resolver-state override and a barrier that parks the worker before
/// it reads the resolver state. Backs `dns_test_maintenance_*`.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) mod hooks {
    use super::TickOutcome;
    use std::os::raw::{c_int, c_void};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex};
    use std::time::{Duration, Instant};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(i32)]
    pub(crate) enum Event {
        Enqueued = 1,
        SnapshotEntered = 2,
        Completed = 3,
    }

    /// `event_kind`, `outcome_kind`, `entries`, `on_main_thread`, `ctx`.
    /// `outcome_kind` and `entries` are meaningful only for `Completed`.
    pub(crate) type Observer = extern "C" fn(c_int, c_int, c_int, bool, *mut c_void);

    pub(crate) fn outcome_kind(outcome: TickOutcome) -> (c_int, c_int) {
        match outcome {
            TickOutcome::Skipped => (0, 0),
            TickOutcome::Coalesced => (1, 0),
            TickOutcome::Wrote(n) => (2, n),
            TickOutcome::TimedOut => (3, 0),
            TickOutcome::Busy => (4, 0),
            TickOutcome::Failed => (5, 0),
        }
    }

    #[derive(Clone, Copy)]
    struct ObserverSlot {
        callback: Observer,
        ctx: usize,
    }

    #[derive(Default)]
    struct Config {
        running_override: Option<bool>,
        injected_raw_code: Option<c_int>,
        hold_on_barrier: bool,
    }

    #[derive(Default)]
    struct Barrier {
        arrived: u64,
        released: u64,
    }

    static CONFIG: Mutex<Config> = Mutex::new(Config {
        running_override: None,
        injected_raw_code: None,
        hold_on_barrier: false,
    });
    static OBSERVER: Mutex<Option<ObserverSlot>> = Mutex::new(None);
    static BARRIER: Mutex<Barrier> = Mutex::new(Barrier {
        arrived: 0,
        released: 0,
    });
    static BARRIER_CHANGED: Condvar = Condvar::new();
    static ACTIVE_WORKERS: AtomicUsize = AtomicUsize::new(0);

    /// Counts a spawned worker as active until it drops, which happens after
    /// its last observer call returned. The in-flight guard releases earlier,
    /// before `Completed` is emitted, so it cannot tell `reset` that the
    /// observer `ctx` is no longer in use.
    pub(super) struct WorkerToken(());

    impl WorkerToken {
        pub(super) fn new() -> Self {
            ACTIVE_WORKERS.fetch_add(1, Ordering::AcqRel);
            Self(())
        }
    }

    impl Drop for WorkerToken {
        fn drop(&mut self) {
            ACTIVE_WORKERS.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn config() -> std::sync::MutexGuard<'static, Config> {
        CONFIG.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn barrier() -> std::sync::MutexGuard<'static, Barrier> {
        BARRIER.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[cfg(target_vendor = "apple")]
    fn on_main_thread() -> bool {
        extern "C" {
            fn pthread_main_np() -> c_int;
        }
        // SAFETY: `pthread_main_np` takes no arguments and only reads the
        // calling thread's identity.
        unsafe { pthread_main_np() != 0 }
    }

    #[cfg(not(target_vendor = "apple"))]
    fn on_main_thread() -> bool {
        false
    }

    /// The callback runs outside every lock, on the thread that produced the
    /// event: the caller of `tick` for `Enqueued` and `Coalesced`, the blocking
    /// worker for the rest.
    pub(super) fn emit(event: Event, outcome: TickOutcome) {
        let slot = *OBSERVER.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(slot) = slot {
            let (kind, entries) = outcome_kind(outcome);
            (slot.callback)(
                event as c_int,
                kind,
                entries,
                on_main_thread(),
                slot.ctx as *mut c_void,
            );
        }
    }

    /// Parks the worker until `release_barrier` grants it a pass, while
    /// `hold_on_barrier` is set. `reset` lets every parked worker through.
    pub(super) fn wait_on_barrier() {
        if !config().hold_on_barrier {
            return;
        }
        let mut b = barrier();
        b.arrived += 1;
        let ticket = b.arrived;
        BARRIER_CHANGED.notify_all();
        while b.released < ticket && config().hold_on_barrier {
            b = BARRIER_CHANGED
                .wait_timeout(b, Duration::from_millis(50))
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    pub(super) fn resolver_running() -> bool {
        match config().running_override {
            Some(running) => running,
            None => crate::dns_is_ready() == 1,
        }
    }

    pub(super) fn snapshot_raw_code() -> c_int {
        let injected = config().injected_raw_code;
        match injected {
            Some(raw) => raw,
            None => crate::dns_snapshot_cache(),
        }
    }

    /// Clears every override, the observer and the barrier, lets parked
    /// workers through and waits up to `timeout` for every worker to finish,
    /// including its last observer call. Returns whether the runner is idle,
    /// that is, whether the caller may free the previous observer `ctx`.
    pub(crate) fn reset(timeout: Duration) -> bool {
        *OBSERVER.lock().unwrap_or_else(|p| p.into_inner()) = None;
        *config() = Config::default();
        {
            let mut b = barrier();
            b.released = b.arrived;
        }
        BARRIER_CHANGED.notify_all();
        let deadline = Instant::now() + timeout;
        while super::IN_FLIGHT.load(Ordering::Acquire) || ACTIVE_WORKERS.load(Ordering::Acquire) > 0
        {
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        true
    }

    pub(crate) fn configure(
        running_override: Option<bool>,
        injected_raw_code: Option<c_int>,
        hold_on_barrier: bool,
    ) {
        *config() = Config {
            running_override,
            injected_raw_code,
            hold_on_barrier,
        };
    }

    pub(crate) fn set_observer(callback: Option<Observer>, ctx: *mut c_void) {
        *OBSERVER.lock().unwrap_or_else(|p| p.into_inner()) =
            callback.map(|callback| ObserverSlot {
                callback,
                ctx: ctx as usize,
            });
    }

    /// Waits until a worker is parked on the barrier without a pass.
    pub(crate) fn wait_barrier_reached(timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut b = barrier();
        while b.arrived <= b.released {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            b = BARRIER_CHANGED
                .wait_timeout(b, deadline - now)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
        true
    }

    /// Grants one pass through the barrier.
    pub(crate) fn release_barrier() {
        barrier().released += 1;
        BARRIER_CHANGED.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::hooks::{self, Event};
    use super::*;
    use std::os::raw::c_void;
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Condvar, MutexGuard};

    const WAIT: Duration = Duration::from_secs(2);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Recorded {
        event: c_int,
        outcome_kind: c_int,
        entries: c_int,
        on_main_thread: bool,
    }

    static EVENTS: Mutex<Vec<Recorded>> = Mutex::new(Vec::new());
    static EVENTS_CHANGED: Condvar = Condvar::new();

    extern "C" fn record(
        event: c_int,
        outcome_kind: c_int,
        entries: c_int,
        on_main_thread: bool,
        _ctx: *mut c_void,
    ) {
        EVENTS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .push(Recorded {
                event,
                outcome_kind,
                entries,
                on_main_thread,
            });
        EVENTS_CHANGED.notify_all();
    }

    /// Serializes every test that drives the process-wide runner, and resets
    /// it on both ends so a failed test cannot leak a parked worker.
    struct Harness {
        _lock: MutexGuard<'static, ()>,
    }

    static RUNNER_LOCK: Mutex<()> = Mutex::new(());

    impl Harness {
        fn new(running: Option<bool>, injected: Option<c_int>, hold: bool) -> Self {
            let lock = RUNNER_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            assert!(hooks::reset(WAIT), "a previous tick is still in flight");
            EVENTS.lock().unwrap_or_else(|p| p.into_inner()).clear();
            hooks::configure(running, injected, hold);
            hooks::set_observer(Some(record), std::ptr::null_mut());
            Self { _lock: lock }
        }

        fn events(&self) -> Vec<Recorded> {
            EVENTS.lock().unwrap_or_else(|p| p.into_inner()).clone()
        }

        fn count(&self, event: Event) -> usize {
            self.events()
                .iter()
                .filter(|e| e.event == event as c_int)
                .count()
        }

        /// Completed outcomes in arrival order.
        fn outcomes(&self) -> Vec<(c_int, c_int)> {
            self.events()
                .iter()
                .filter(|e| e.event == Event::Completed as c_int)
                .map(|e| (e.outcome_kind, e.entries))
                .collect()
        }

        fn wait_for_completed(&self, count: usize) {
            let deadline = std::time::Instant::now() + WAIT;
            let mut events = EVENTS.lock().unwrap_or_else(|p| p.into_inner());
            loop {
                let completed = events
                    .iter()
                    .filter(|e| e.event == Event::Completed as c_int)
                    .count();
                if completed >= count {
                    return;
                }
                let now = std::time::Instant::now();
                assert!(now < deadline, "tick did not complete within {WAIT:?}");
                events = EVENTS_CHANGED
                    .wait_timeout(events, deadline - now)
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
        }

        /// Equivalent of running one queued tick: let the parked worker
        /// through and wait for its `Completed`.
        fn run_pending(&self) {
            let completed = self.count(Event::Completed);
            assert!(hooks::wait_barrier_reached(WAIT), "no tick is parked");
            hooks::release_barrier();
            self.wait_for_completed(completed + 1);
        }
    }

    impl Drop for Harness {
        fn drop(&mut self) {
            hooks::reset(WAIT);
        }
    }

    fn outcome(o: TickOutcome) -> (c_int, c_int) {
        hooks::outcome_kind(o)
    }

    // Port of `MaintenanceSchedulingPolicyTests.testSnapshotNeverRunsOnTheMainQueue`.
    #[test]
    fn snapshot_never_runs_on_the_main_thread() {
        let h = Harness::new(Some(true), Some(7), false);

        tick();
        h.wait_for_completed(1);

        assert_eq!(h.outcomes(), vec![outcome(TickOutcome::Wrote(7))]);
        let entered: Vec<_> = h
            .events()
            .into_iter()
            .filter(|e| e.event == Event::SnapshotEntered as c_int)
            .collect();
        assert_eq!(entered.len(), 1);
        assert!(
            !entered[0].on_main_thread,
            "the blocking cache snapshot must never stall the agent main queue"
        );
    }

    // Port of `testOverlappingTicksCoalesceIntoTheRunningSnapshot`.
    #[test]
    fn overlapping_ticks_coalesce_into_the_running_snapshot() {
        let h = Harness::new(Some(true), Some(1), true);

        tick();
        tick();

        assert_eq!(
            h.count(Event::Enqueued),
            1,
            "a second tick must not queue another blocking snapshot"
        );
        assert_eq!(h.outcomes(), vec![outcome(TickOutcome::Coalesced)]);

        h.run_pending();

        assert_eq!(h.count(Event::SnapshotEntered), 1);
        assert_eq!(
            h.outcomes(),
            vec![
                outcome(TickOutcome::Coalesced),
                outcome(TickOutcome::Wrote(1))
            ]
        );

        tick();
        assert_eq!(
            h.count(Event::Enqueued),
            2,
            "the in-flight guard must release once the snapshot returns"
        );
        h.run_pending();
    }

    /// A refused acquisition must not touch the slot the parked worker owns,
    /// however many ticks pile up behind it.
    #[test]
    fn ticks_behind_a_parked_snapshot_never_enqueue_a_second_worker() {
        let h = Harness::new(Some(true), Some(4), true);

        tick();
        assert!(hooks::wait_barrier_reached(WAIT), "first tick never parked");
        tick();
        tick();
        tick();

        assert_eq!(
            h.count(Event::Enqueued),
            1,
            "a coalesced tick must leave the in-flight slot to its owner"
        );
        assert_eq!(
            h.outcomes(),
            vec![outcome(TickOutcome::Coalesced); 3],
            "every tick behind the parked snapshot is coalesced"
        );

        h.run_pending();

        assert_eq!(h.count(Event::SnapshotEntered), 1);
        assert_eq!(
            h.outcomes(),
            vec![
                outcome(TickOutcome::Coalesced),
                outcome(TickOutcome::Coalesced),
                outcome(TickOutcome::Coalesced),
                outcome(TickOutcome::Wrote(4)),
            ]
        );
    }

    /// Blocks the observer inside `Completed` until `open` is called.
    struct CompletedGate {
        state: Mutex<(bool, bool, bool)>,
        changed: Condvar,
    }

    static COMPLETED_GATE: CompletedGate = CompletedGate {
        // (callback entered, gate open, callback returned)
        state: Mutex::new((false, false, false)),
        changed: Condvar::new(),
    };

    impl CompletedGate {
        fn lock(&self) -> MutexGuard<'_, (bool, bool, bool)> {
            self.state.lock().unwrap_or_else(|p| p.into_inner())
        }

        fn close(&self) {
            *self.lock() = (false, false, false);
        }

        fn open(&self) {
            self.lock().1 = true;
            self.changed.notify_all();
        }

        fn wait_entered(&self) {
            let deadline = std::time::Instant::now() + WAIT;
            let mut s = self.lock();
            while !s.0 {
                let now = std::time::Instant::now();
                assert!(now < deadline, "Completed observer never entered");
                s = self
                    .changed
                    .wait_timeout(s, deadline - now)
                    .unwrap_or_else(|p| p.into_inner())
                    .0;
            }
        }

        fn returned(&self) -> bool {
            self.lock().2
        }
    }

    /// Opens the gate when the test ends, so a failed assertion cannot leave
    /// the worker blocked inside the observer for every later test.
    struct OpenOnDrop;
    impl Drop for OpenOnDrop {
        fn drop(&mut self) {
            COMPLETED_GATE.open();
        }
    }

    extern "C" fn block_in_completed(
        event: c_int,
        _outcome_kind: c_int,
        _entries: c_int,
        _on_main_thread: bool,
        _ctx: *mut c_void,
    ) {
        if event != Event::Completed as c_int {
            return;
        }
        let mut s = COMPLETED_GATE.lock();
        s.0 = true;
        COMPLETED_GATE.changed.notify_all();
        while !s.1 {
            s = COMPLETED_GATE
                .changed
                .wait(s)
                .unwrap_or_else(|p| p.into_inner());
        }
        s.2 = true;
    }

    /// The caller frees the observer `ctx` once reset reports idle, so idle
    /// must mean the worker's last observer call has returned.
    #[test]
    fn reset_is_not_idle_while_the_completed_observer_still_runs() {
        let _h = Harness::new(Some(true), Some(2), false);
        COMPLETED_GATE.close();
        let _open = OpenOnDrop;
        hooks::set_observer(Some(block_in_completed), std::ptr::null_mut());

        tick();
        COMPLETED_GATE.wait_entered();

        assert!(
            !hooks::reset(Duration::from_millis(200)),
            "reset reported idle while the Completed observer was still running"
        );

        COMPLETED_GATE.open();
        assert!(
            hooks::reset(WAIT),
            "worker did not finish after the gate opened"
        );
        assert!(
            COMPLETED_GATE.returned(),
            "reset reported idle before the Completed observer returned"
        );
    }

    /// The coalesced tick reports `Completed` synchronously on its caller.
    /// Reset must wait for that observer call too, not only for spawned workers.
    #[test]
    fn reset_is_not_idle_while_a_coalesced_observer_still_runs() {
        let _h = Harness::new(Some(true), Some(2), false);
        COMPLETED_GATE.close();
        let _open = OpenOnDrop;
        hooks::set_observer(Some(block_in_completed), std::ptr::null_mut());

        let held = InFlightGuard::try_acquire().expect("no tick may be in flight");
        let coalesced = std::thread::spawn(tick);
        COMPLETED_GATE.wait_entered();
        drop(held);

        assert!(
            !hooks::reset(Duration::from_millis(200)),
            "reset reported idle while the coalesced Completed observer was still running"
        );

        COMPLETED_GATE.open();
        coalesced.join().expect("coalesced tick");
        assert!(hooks::reset(WAIT), "the coalesced tick did not finish");
        assert!(
            COMPLETED_GATE.returned(),
            "reset reported idle before the coalesced observer returned"
        );
    }

    // Port of `testBackendTimeoutIsSurfacedInsteadOfLookingLikeSuccess`.
    #[test]
    fn backend_timeout_is_surfaced_instead_of_looking_like_success() {
        let h = Harness::new(Some(true), Some(-2), true);

        tick();
        h.run_pending();

        assert_eq!(h.outcomes(), vec![outcome(TickOutcome::TimedOut)]);
    }

    // Port of `testFailedSnapshotStillReleasesTheInFlightGuard`.
    #[test]
    fn failed_snapshot_still_releases_the_in_flight_guard() {
        let h = Harness::new(Some(true), Some(-1), true);

        tick();
        h.run_pending();
        tick();
        h.run_pending();

        assert_eq!(
            h.outcomes(),
            vec![outcome(TickOutcome::Failed), outcome(TickOutcome::Failed)]
        );
    }

    // Port of `testStoppedResolverSkipsTheSnapshotEntirely`.
    #[test]
    fn stopped_resolver_skips_the_snapshot_entirely() {
        let h = Harness::new(Some(false), Some(0), true);

        tick();
        h.run_pending();

        assert_eq!(h.outcomes(), vec![outcome(TickOutcome::Skipped)]);
        assert_eq!(h.count(Event::SnapshotEntered), 0);
    }

    // Port of `testResolverBusySnapshotIsAnOutcomeOfItsOwnAndNotAFailure`.
    #[test]
    fn resolver_busy_snapshot_is_an_outcome_of_its_own_and_not_a_failure() {
        let h = Harness::new(Some(true), Some(-3), true);

        tick();
        h.run_pending();
        tick();
        h.run_pending();

        assert_eq!(
            h.outcomes(),
            vec![outcome(TickOutcome::Busy), outcome(TickOutcome::Busy)],
            "a coalesced write is expected state, not a failed snapshot, and it must not wedge the guard"
        );
    }

    // Port of `testCacheSnapshotResultMapsBackendReturnCodes`.
    #[test]
    fn cache_snapshot_result_maps_backend_return_codes() {
        assert_eq!(cache_snapshot_result(12), TickOutcome::Wrote(12));
        assert_eq!(cache_snapshot_result(0), TickOutcome::Wrote(0));
        assert_eq!(
            cache_snapshot_result(-2),
            TickOutcome::TimedOut,
            "the periodic snapshot deadline must stay distinguishable from a plain failure"
        );
        assert_eq!(
            cache_snapshot_result(-3),
            TickOutcome::Busy,
            "a coalesced write must not reach the agent as a failure"
        );
        assert_eq!(cache_snapshot_result(-1), TickOutcome::Failed);
        assert_eq!(cache_snapshot_result(-99), TickOutcome::Failed);
    }

    #[test]
    fn injected_unknown_code_completes_as_failed_within_two_seconds() {
        let h = Harness::new(Some(true), Some(-99), false);
        let started = std::time::Instant::now();

        tick();
        h.wait_for_completed(1);

        assert!(started.elapsed() < WAIT);
        assert_eq!(h.outcomes(), vec![outcome(TickOutcome::Failed)]);
    }

    /// Without an override the runner reads the real lifecycle: a stopped
    /// resolver never reaches `dns_snapshot_cache`.
    #[test]
    fn real_stopped_resolver_is_skipped_silently() {
        let _state = crate::state::test_lock();
        assert_eq!(crate::dns_shutdown(1), 1);
        let h = Harness::new(None, None, false);

        tick();
        h.wait_for_completed(1);

        assert_eq!(h.outcomes(), vec![outcome(TickOutcome::Skipped)]);
        assert_eq!(h.count(Event::SnapshotEntered), 0);
    }

    struct Shutdown;
    impl Drop for Shutdown {
        fn drop(&mut self) {
            crate::dns_shutdown(1);
            // SAFETY: NULL clears the cache path.
            unsafe { crate::dns_set_cache_path(std::ptr::null()) };
        }
    }

    fn serve_with_cache_path(dump: &std::path::Path) -> Shutdown {
        assert_eq!(crate::dns_shutdown(1), 1);
        let c = std::ffi::CString::new(dump.to_string_lossy().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated string for the call.
        unsafe { crate::dns_set_cache_path(c.as_ptr()) };
        assert_eq!(crate::dns_init(0), 1);
        Shutdown
    }

    /// The real backend, end to end: a serving resolver with a cache path gets
    /// its dump written by the tick.
    #[test]
    fn real_serving_resolver_writes_the_dump() {
        let _state = crate::state::test_lock();
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        let _serving = serve_with_cache_path(&dump);
        let h = Harness::new(None, None, false);

        tick();
        h.wait_for_completed(1);

        let completed = h.outcomes();
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].0, 2, "expected Wrote, got {completed:?}");
        assert!(dump.exists());
    }

    /// A writer that outlived the previous tick's deadline still owns the
    /// resolver's single flight, and the real backend answers `-3`.
    #[test]
    fn real_writer_in_flight_reports_busy() {
        let _state = crate::state::test_lock();
        let temp = tempfile::TempDir::new().unwrap();
        let dump = temp.path().join("cache.dump");
        let _serving = serve_with_cache_path(&dump);
        let writer = crate::SnapshotWriterGuard::try_acquire().expect("no writer may be active");
        let h = Harness::new(None, None, false);

        tick();
        h.wait_for_completed(1);
        drop(writer);

        assert_eq!(h.outcomes(), vec![outcome(TickOutcome::Busy)]);
        assert!(!dump.exists(), "the refused tick must not write a dump");
    }

    /// A resolver bounce must not touch the timer: same task, still armed.
    #[test]
    fn resolver_bounce_does_not_reset_the_timer() {
        let _state = crate::state::test_lock();
        stop_timer();
        start_timer();
        let armed = TIMER.task_id().expect("timer armed");

        assert_eq!(crate::dns_shutdown(1), 1);
        assert_eq!(crate::dns_init(0), 1);
        assert_eq!(crate::dns_shutdown(1), 1);
        start_timer();

        assert_eq!(TIMER.task_id(), Some(armed));
        stop_timer();
        assert_eq!(TIMER.task_id(), None);
    }

    async fn advance(d: Duration) {
        tokio::time::advance(d).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
    }

    /// A tick counter local to one test, plus the callback that bumps it.
    fn counter() -> (Arc<AtomicUsize>, impl Fn() + Send + 'static) {
        let ticks = Arc::new(AtomicUsize::new(0));
        let bump = Arc::clone(&ticks);
        (ticks, move || {
            bump.fetch_add(1, Ordering::SeqCst);
        })
    }

    #[tokio::test(start_paused = true)]
    async fn first_tick_fires_one_hour_after_start_and_hourly_after() {
        let timer = MaintenanceTimer::new();
        let (ticks, on_tick) = counter();
        assert!(timer.start(&Handle::current(), on_tick));

        advance(Duration::from_secs(3599)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), 0, "no tick before +3600 s");
        advance(Duration::from_secs(1)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
        advance(Duration::from_secs(3600)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), 2);
        timer.stop();
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_start_keeps_the_original_origin() {
        let timer = MaintenanceTimer::new();
        let (ticks, on_tick) = counter();
        assert!(timer.start(&Handle::current(), on_tick));
        advance(Duration::from_secs(1800)).await;

        let (second_ticks, second_on_tick) = counter();
        assert!(!timer.start(&Handle::current(), second_on_tick));
        advance(Duration::from_secs(1800)).await;

        assert_eq!(ticks.load(Ordering::SeqCst), 1);
        assert_eq!(second_ticks.load(Ordering::SeqCst), 0);
        timer.stop();
    }

    #[tokio::test(start_paused = true)]
    async fn stop_disarms_and_restart_rearms_from_the_restart() {
        let timer = MaintenanceTimer::new();
        let (first_ticks, on_tick) = counter();
        assert!(timer.start(&Handle::current(), on_tick));
        advance(Duration::from_secs(1800)).await;
        timer.stop();
        advance(Duration::from_secs(7200)).await;
        assert_eq!(
            first_ticks.load(Ordering::SeqCst),
            0,
            "a stopped timer never ticks"
        );

        let (ticks, on_tick) = counter();
        assert!(timer.start(&Handle::current(), on_tick));
        advance(Duration::from_secs(3599)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), 0);
        advance(Duration::from_secs(1)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
        timer.stop();
    }

    /// `MissedTickBehavior::Delay`: a tick that ran late pushes the next one a
    /// full hour after it instead of firing a burst to catch up.
    #[tokio::test(start_paused = true)]
    async fn a_late_tick_delays_the_next_one_instead_of_bursting() {
        let timer = MaintenanceTimer::new();
        let (ticks, on_tick) = counter();
        assert!(timer.start(&Handle::current(), on_tick));

        advance(Duration::from_secs(3 * 3600 + 600)).await;
        assert_eq!(
            ticks.load(Ordering::SeqCst),
            1,
            "missed ticks must not burst"
        );
        advance(Duration::from_secs(3599)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), 1);
        advance(Duration::from_secs(1)).await;
        assert_eq!(ticks.load(Ordering::SeqCst), 2);
        timer.stop();
    }
}
