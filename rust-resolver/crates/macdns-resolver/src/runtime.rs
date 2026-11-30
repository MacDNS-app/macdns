// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use hickory_resolver::net::runtime::iocompat::AsyncIoTokioAsStd;
use hickory_resolver::net::runtime::{RuntimeProvider, Spawn, TokioRuntimeProvider, TokioTime};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::runtime::{Handle, Id, Runtime, RuntimeFlavor};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;

/// Mutex + Condvar lock supporting both blocking acquisition and deadline-bounded
/// acquisition. Its guard is `Send`, so ownership can transfer to a background
/// finalizer or an FFI token table safely across threads.
pub(crate) struct TimedLock {
    locked: Mutex<bool>,
    cv: Condvar,
    /// The thread that acquired the lock, so tests can tell whether a host log
    /// callback runs on the thread that holds it.
    #[cfg(test)]
    owner: Mutex<Option<std::thread::ThreadId>>,
}

pub(crate) struct TimedLockGuard<'a> {
    lock: &'a TimedLock,
}

impl TimedLock {
    pub(crate) const fn new() -> Self {
        Self {
            locked: Mutex::new(false),
            cv: Condvar::new(),
            #[cfg(test)]
            owner: Mutex::new(None),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_held_by_current_thread(&self) -> bool {
        *self.owner.lock().unwrap_or_else(|p| p.into_inner()) == Some(std::thread::current().id())
    }

    fn acquired(&self) -> TimedLockGuard<'_> {
        #[cfg(test)]
        {
            *self.owner.lock().unwrap_or_else(|p| p.into_inner()) =
                Some(std::thread::current().id());
        }
        TimedLockGuard { lock: self }
    }

    pub(crate) fn lock(&self) -> TimedLockGuard<'_> {
        let mut locked = self.locked.lock().unwrap_or_else(|p| p.into_inner());
        while *locked {
            locked = self.cv.wait(locked).unwrap_or_else(|p| p.into_inner());
        }
        *locked = true;
        drop(locked);
        self.acquired()
    }

    pub(crate) fn try_lock_until(&self, deadline: Instant) -> Option<TimedLockGuard<'_>> {
        let mut locked = self.locked.lock().unwrap_or_else(|p| p.into_inner());
        while *locked {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (guard, wait_res) = self
                .cv
                .wait_timeout(locked, remaining)
                .unwrap_or_else(|p| p.into_inner());
            locked = guard;
            if *locked && wait_res.timed_out() {
                return None;
            }
        }
        *locked = true;
        drop(locked);
        Some(self.acquired())
    }
}

impl Drop for TimedLockGuard<'_> {
    fn drop(&mut self) {
        #[cfg(test)]
        {
            *self.lock.owner.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
        let mut locked = self.lock.locked.lock().unwrap_or_else(|p| p.into_inner());
        *locked = false;
        self.lock.cv.notify_one();
    }
}

/// Persistent process-wide Tokio runtime. Created lazily once and never torn
/// down. Hosts process-lifetime background work (maintenance timer, stopped-mode
/// `block_on`, shutdown cache snapshots, and the per-generation teardown
/// finalizer).
static PROCESS_RUNTIME: OnceLock<Runtime> = OnceLock::new();

pub fn process_runtime() -> &'static Runtime {
    PROCESS_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("macdns-proc")
            .enable_all()
            .build()
            .expect("process runtime must build")
    })
}

pub fn process_spawn<F, T>(future: F) -> JoinHandle<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    process_runtime().spawn(future)
}

pub fn process_block_on<F, T>(future: F) -> Result<T, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    block_on_handle(process_runtime().handle().clone(), future)
}

fn block_on_handle<F, T>(handle: Handle, future: F) -> Result<T, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    match Handle::try_current() {
        Ok(current) if current.runtime_flavor() == RuntimeFlavor::MultiThread => {
            Ok(tokio::task::block_in_place(|| handle.block_on(future)))
        }
        Ok(_) => std::thread::Builder::new()
            .name("macdns-block-on".into())
            .spawn(move || handle.block_on(future))
            .map_err(|e| e.to_string())?
            .join()
            .map_err(|_| "block_on helper thread panicked".to_string()),
        Err(_) => Ok(handle.block_on(future)),
    }
}

struct ScopeState {
    accepting: bool,
    next_id: u64,
    active: usize,
    handles: HashMap<u64, AbortHandle>,
}

struct ScopeInner {
    state: Mutex<ScopeState>,
    empty_cv: Condvar,
}

struct TaskGuard {
    inner: Arc<ScopeInner>,
    id: u64,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        st.handles.remove(&self.id);
        st.active = st.active.saturating_sub(1);
        if st.active == 0 {
            self.inner.empty_cv.notify_all();
        }
    }
}

/// Tracks every async task belonging to one resolver session. Closing the scope
/// stops new admissions and cancels the session token; stragglers can be awaited
/// up to a bounded grace period and aborted explicitly before the session's
/// Tokio runtime is dropped.
pub struct SessionScope {
    generation: u64,
    handle: Handle,
    cancel: CancellationToken,
    inner: Arc<ScopeInner>,
}

impl SessionScope {
    fn new(generation: u64, handle: Handle) -> Self {
        Self {
            generation,
            handle,
            cancel: CancellationToken::new(),
            inner: Arc::new(ScopeInner {
                state: Mutex::new(ScopeState {
                    accepting: true,
                    next_id: 1,
                    active: 0,
                    handles: HashMap::new(),
                }),
                empty_cv: Condvar::new(),
            }),
        }
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn handle(&self) -> &Handle {
        &self.handle
    }

    pub fn runtime_id(&self) -> Id {
        self.handle.id()
    }

    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    pub fn is_accepting(&self) -> bool {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .accepting
    }

    pub fn is_closed(&self) -> bool {
        !self.is_accepting()
    }

    pub fn active_count(&self) -> usize {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .active
    }

    pub fn spawn<F, T>(&self, future: F) -> Result<JoinHandle<T>, String>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        if !st.accepting {
            return Err("session scope is closing".into());
        }
        let id = st.next_id;
        st.next_id = st.next_id.wrapping_add(1);
        st.active += 1;
        let guard = TaskGuard {
            inner: Arc::clone(&self.inner),
            id,
        };
        let join = self.handle.spawn(async move {
            let _guard = guard;
            future.await
        });
        st.handles.insert(id, join.abort_handle());
        Ok(join)
    }

    pub fn block_on<F, T>(&self, future: F) -> Result<T, String>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        block_on_handle(self.handle.clone(), future)
    }

    pub fn close(&self) {
        {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            st.accepting = false;
        }
        self.cancel.cancel();
    }

    pub fn abort_all(&self) {
        let handles: Vec<AbortHandle> = {
            let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
            st.accepting = false;
            st.handles.values().cloned().collect()
        };
        self.cancel.cancel();
        for abort in handles {
            abort.abort();
        }
    }

    pub fn wait_until_empty(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.inner.state.lock().unwrap_or_else(|p| p.into_inner());
        while st.active > 0 {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            let (guard, wait_res) = self
                .inner
                .empty_cv
                .wait_timeout(st, remaining)
                .unwrap_or_else(|p| p.into_inner());
            st = guard;
            if st.active > 0 && wait_res.timed_out() {
                return false;
            }
        }
        true
    }
}

/// One per-session Tokio runtime and its task scope. Destroyed by a real
/// `drop(runtime)` on `process_runtime()`'s blocking pool before `Stopped (0)`
/// is published, guaranteeing zero session sockets survive teardown.
pub struct SessionRuntime {
    runtime: Runtime,
    scope: Arc<SessionScope>,
}

impl SessionRuntime {
    pub fn into_parts(self) -> (Runtime, Arc<SessionScope>) {
        (self.runtime, self.scope)
    }

    pub fn into_scope_close(&self) {
        self.scope.close();
    }

    pub fn scope_runtime_id(&self) -> Id {
        self.scope.runtime_id()
    }
}

static SESSION: OnceLock<Mutex<Option<SessionRuntime>>> = OnceLock::new();

fn session_slot() -> &'static Mutex<Option<SessionRuntime>> {
    SESSION.get_or_init(|| Mutex::new(None))
}

/// Every session runtime that has not been dropped yet, keyed by its runtime
/// id, so a task finds its own session after shutdown took it out of the
/// slot. Tokio never reuses a runtime id.
static SESSION_SCOPES: Mutex<Vec<(Id, std::sync::Weak<SessionScope>)>> = Mutex::new(Vec::new());

fn register_session_scope(scope: &Arc<SessionScope>) {
    let mut scopes = SESSION_SCOPES.lock().unwrap_or_else(|p| p.into_inner());
    scopes.retain(|(_, weak)| weak.strong_count() > 0);
    scopes.push((scope.runtime_id(), Arc::downgrade(scope)));
}

fn session_scope_for_runtime(id: Id) -> Option<Arc<SessionScope>> {
    SESSION_SCOPES
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .find(|(runtime, _)| *runtime == id)
        .and_then(|(_, weak)| weak.upgrade())
}

/// The scope of the session whose runtime the caller runs on, whether or not
/// that session is still in the active slot. `None` off any runtime and on a
/// runtime that no session owns (standalone unit-test runtimes).
pub fn current_session_scope() -> Option<Arc<SessionScope>> {
    session_scope_for_runtime(Handle::try_current().ok()?.id())
}

/// Spawns into `owner` when the caller belongs to a session, so the task is
/// tracked by that session's drain or refused once it closed. Only a caller
/// that no session owns spawns on its own runtime.
pub fn spawn_owned<F, T>(
    owner: Option<&Arc<SessionScope>>,
    future: F,
) -> Result<JoinHandle<T>, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    match owner {
        Some(scope) => scope.spawn(future),
        None => Handle::try_current()
            .map(|current| current.spawn(future))
            .map_err(|e| e.to_string()),
    }
}

pub fn start_session_runtime_for_generation(generation: u64) -> Result<Arc<SessionScope>, String> {
    let mut guard = session_slot().lock().map_err(|e| e.to_string())?;
    if let Some(existing) = guard.as_ref() {
        return Ok(Arc::clone(&existing.scope));
    }
    // A fixed 4 workers saturated one core on M-series Macs under bursty
    // browser load. Beyond 8 threads a localhost DNS proxy gains no latency
    // and context-switch overhead starts to dominate.
    let workers = num_cpus::get_physical().clamp(2, 8);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_name("macdns-dns")
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let scope = Arc::new(SessionScope::new(generation, runtime.handle().clone()));
    register_session_scope(&scope);
    *guard = Some(SessionRuntime {
        runtime,
        scope: Arc::clone(&scope),
    });
    Ok(scope)
}

pub fn start_session_runtime() -> Result<Arc<SessionScope>, String> {
    start_session_runtime_for_generation(0)
}

pub fn start_runtime() -> Result<(), String> {
    start_session_runtime().map(|_| ())
}

pub fn take_session_runtime() -> Option<SessionRuntime> {
    let mut guard = match session_slot().lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    guard.take()
}

pub fn active_scope() -> Option<Arc<SessionScope>> {
    session_slot()
        .lock()
        .ok()?
        .as_ref()
        .map(|s| Arc::clone(&s.scope))
}

pub fn active_scope_for_session(expected_session: u64) -> Option<Arc<SessionScope>> {
    if expected_session == 0 {
        return None;
    }
    active_scope().filter(|s| s.generation() == expected_session && s.is_accepting())
}

pub fn is_running() -> bool {
    active_scope().is_some_and(|s| s.is_accepting())
}

pub fn cancel_token() -> Option<CancellationToken> {
    active_scope().map(|s| s.cancel_token())
}

pub fn spawn<F, T>(future: F) -> Result<JoinHandle<T>, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let scope = active_scope().ok_or_else(|| "runtime not started".to_string())?;
    scope.spawn(future)
}

/// Spawns on the scope of the session whose runtime the caller runs on, even
/// one shutdown already took out of the slot, so a closed session refuses the
/// task. Off-runtime callers use the active session. Only a runtime that no
/// session owns (standalone unit tests) spawns on itself.
pub fn spawn_on_current_or_global<F, T>(future: F) -> Result<JoinHandle<T>, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if Handle::try_current().is_err() {
        return spawn(future);
    }
    spawn_owned(current_session_scope().as_ref(), future)
}

/// Runs a future to completion on the active session runtime when one is live,
/// or on the persistent process runtime when stopped (pre-init or post-shutdown).
pub fn block_on<F, T>(future: F) -> Result<T, String>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if let Some(scope) = active_scope() {
        scope.block_on(future)
    } else {
        process_block_on(future)
    }
}

/// Synchronous teardown helper for internal call sites (tests and init error
/// cleanup). Drains the session scope and completes a real `drop(session_rt)` on
/// `process_runtime()`'s blocking pool before returning.
pub fn stop_runtime(drain_budget: Duration) {
    let Some(session) = take_session_runtime() else {
        return;
    };
    let (session_rt, scope) = session.into_parts();
    scope.close();
    let grace = drain_budget.min(Duration::from_millis(500));
    if !scope.wait_until_empty(grace) {
        scope.abort_all();
        let _ = scope.wait_until_empty(drain_budget.saturating_sub(grace));
    }
    let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
    process_runtime().spawn_blocking(move || {
        drop(session_rt);
        let _ = tx.send(());
    });
    let _ = rx.recv();
}

/// Hickory `Spawn` handle that enrolls background tasks (`DnsExchange` and the
/// patched `h2` driver) into the owning `SessionScope`, falling back to the
/// ambient Tokio runtime for unit tests built outside `dns_init`.
#[derive(Clone)]
pub struct SessionRuntimeHandle {
    scope: Option<Arc<SessionScope>>,
}

impl Spawn for SessionRuntimeHandle {
    fn spawn_bg(&mut self, future: impl Future<Output = ()> + Send + 'static) {
        if let Some(scope) = &self.scope {
            if let Err(err) = scope.spawn(future) {
                log::debug!(
                    "session runtime handle refused background spawn on closed scope (gen={}): {}",
                    scope.generation(),
                    err
                );
            }
            return;
        }
        if let Ok(current) = Handle::try_current() {
            if let Some(scope) = session_scope_for_runtime(current.id()) {
                if let Err(err) = scope.spawn(future) {
                    log::debug!(
                        "session runtime handle refused background spawn on closed scope (gen={}): {}",
                        scope.generation(),
                        err
                    );
                }
                return;
            }
            current.spawn(future);
        } else if let Some(scope) = active_scope() {
            if let Err(err) = scope.spawn(future) {
                log::debug!(
                    "session runtime handle refused background spawn on closed scope (gen={}): {}",
                    scope.generation(),
                    err
                );
            }
        }
    }
}

/// Hickory `RuntimeProvider` backed by the session's `SessionScope` so every
/// DoH HTTP/2 driver, exchange driver, and UDP/TCP forwarding task is tracked
/// and torn down with `SessionRuntime`.
#[derive(Clone)]
pub struct SessionRuntimeProvider {
    inner: TokioRuntimeProvider,
    scope: Option<Arc<SessionScope>>,
}

impl SessionRuntimeProvider {
    pub fn new() -> Self {
        Self {
            inner: TokioRuntimeProvider::default(),
            scope: active_scope(),
        }
    }

    pub fn for_scope(scope: Arc<SessionScope>) -> Self {
        Self {
            inner: TokioRuntimeProvider::default(),
            scope: Some(scope),
        }
    }

    pub fn for_optional_scope(scope: Option<Arc<SessionScope>>) -> Self {
        match scope {
            Some(scope) => Self::for_scope(scope),
            None => Self::new(),
        }
    }
}

impl Default for SessionRuntimeProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl RuntimeProvider for SessionRuntimeProvider {
    type Handle = SessionRuntimeHandle;
    type Timer = TokioTime;
    type Udp = UdpSocket;
    type Tcp = AsyncIoTokioAsStd<TcpStream>;

    fn create_handle(&self) -> Self::Handle {
        SessionRuntimeHandle {
            scope: self.scope.clone(),
        }
    }

    fn connect_tcp(
        &self,
        server_addr: SocketAddr,
        bind_addr: Option<SocketAddr>,
        wait_for: Option<Duration>,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Tcp, io::Error>>>> {
        self.inner.connect_tcp(server_addr, bind_addr, wait_for)
    }

    fn bind_udp(
        &self,
        local_addr: SocketAddr,
        server_addr: SocketAddr,
    ) -> Pin<Box<dyn Send + Future<Output = Result<Self::Udp, io::Error>>>> {
        self.inner.bind_udp(local_addr, server_addr)
    }
}

pub type SessionResolver = hickory_resolver::Resolver<SessionRuntimeProvider>;

#[cfg(test)]
mod tests {
    use super::*;

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        crate::state::test_lock()
    }

    #[test]
    fn start_then_stop_returns_ownership() {
        let _guard = lock();
        stop_runtime(Duration::from_secs(2));
        start_runtime().unwrap();
        assert!(is_running());
        stop_runtime(Duration::from_secs(2));
        assert!(!is_running());
    }

    #[test]
    fn double_start_is_idempotent() {
        let _guard = lock();
        stop_runtime(Duration::from_secs(2));
        start_runtime().unwrap();
        let second = start_runtime();
        assert!(second.is_ok());
        stop_runtime(Duration::from_secs(2));
    }

    #[test]
    fn restart_after_stop_succeeds() {
        let _guard = lock();
        stop_runtime(Duration::from_secs(2));
        start_runtime().unwrap();
        stop_runtime(Duration::from_secs(2));
        assert!(!is_running());
        start_runtime().unwrap();
        assert!(is_running());
        stop_runtime(Duration::from_secs(2));
    }

    #[test]
    fn block_on_and_process_spawn_work_pre_init_and_post_shutdown() {
        let _guard = lock();
        stop_runtime(Duration::from_secs(2));
        assert!(!is_running());

        // Pre-init: block_on and process_spawn run on process_runtime(); session spawn fails.
        assert_eq!(block_on(async { 11u8 }).unwrap(), 11);
        assert!(spawn(async {}).is_err());
        let handle = process_spawn(async { 22u8 });
        assert_eq!(
            process_block_on(async move { handle.await.unwrap() }).unwrap(),
            22
        );

        // Session running -> stopped -> post-shutdown.
        start_runtime().unwrap();
        assert_eq!(block_on(async { 33u8 }).unwrap(), 33);
        stop_runtime(Duration::from_secs(2));
        assert!(!is_running());

        assert_eq!(block_on(async { 44u8 }).unwrap(), 44);
        assert!(spawn(async {}).is_err());
        let handle = process_spawn(async { 55u8 });
        assert_eq!(
            process_block_on(async move { handle.await.unwrap() }).unwrap(),
            55
        );
    }

    #[test]
    fn spawn_during_block_on_does_not_deadlock() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let _guard = lock();
        stop_runtime(Duration::from_secs(2));
        start_runtime().unwrap();

        let outer_done = Arc::new(AtomicBool::new(false));
        let outer_done_for_block = outer_done.clone();

        let result = block_on(async move {
            let flag = Arc::new(AtomicBool::new(false));
            let flag_for_task = flag.clone();
            let _ = spawn(async move {
                flag_for_task.store(true, Ordering::Release);
            });
            for _ in 0..50 {
                if flag.load(Ordering::Acquire) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            outer_done_for_block.store(true, Ordering::Release);
            flag.load(Ordering::Acquire)
        })
        .unwrap();

        assert!(result, "spawn from inside block_on must complete");
        assert!(outer_done.load(Ordering::Acquire));
        stop_runtime(Duration::from_secs(2));
    }

    #[test]
    fn block_on_from_runtime_worker_completes() {
        let _guard = lock();
        stop_runtime(Duration::from_secs(2));
        start_runtime().unwrap();

        let (tx, rx) = std::sync::mpsc::channel();
        let handle = spawn(async move {
            let result = block_on(async { 42u8 });
            tx.send(result).unwrap();
        })
        .unwrap();

        let result = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("runtime worker must not deadlock in block_on");
        assert_eq!(result.unwrap(), 42);
        drop(handle);
        stop_runtime(Duration::from_secs(2));
    }

    /// Runs `spawn_child` inside a task of a session that shutdown already took
    /// out of the slot and closed, as a lookup still running at that point
    /// would. Returns whether the spawn was admitted and whether the child ran
    /// while the runtime was still alive.
    fn spawn_from_retired_session_task(
        spawn_child: impl FnOnce(Arc<std::sync::atomic::AtomicBool>) -> bool + Send + 'static,
    ) -> (bool, bool) {
        use std::sync::atomic::{AtomicBool, Ordering};
        stop_runtime(Duration::from_secs(2));
        let scope = start_session_runtime_for_generation(u64::MAX - 31).unwrap();
        let (go_tx, go_rx) = tokio::sync::oneshot::channel::<()>();
        let (admitted_tx, admitted_rx) = std::sync::mpsc::channel();
        let ran = Arc::new(AtomicBool::new(false));
        let ran_for_child = Arc::clone(&ran);
        scope
            .spawn(async move {
                let _ = go_rx.await;
                let _ = admitted_tx.send(spawn_child(ran_for_child));
            })
            .unwrap();
        drop(scope);

        let (session_rt, scope) = take_session_runtime().unwrap().into_parts();
        scope.close();
        go_tx.send(()).unwrap();
        let admitted = admitted_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the session task must run");
        assert!(scope.wait_until_empty(Duration::from_secs(2)));
        // The runtime is still alive, so a child that escaped the scope runs now.
        std::thread::sleep(Duration::from_millis(200));
        let ran = ran.load(Ordering::Acquire);
        drop(session_rt);
        (admitted, ran)
    }

    #[test]
    fn spawn_from_a_retired_session_task_is_refused() {
        let _guard = lock();
        let (admitted, ran) = spawn_from_retired_session_task(|ran| {
            spawn_on_current_or_global(async move {
                ran.store(true, std::sync::atomic::Ordering::Release);
            })
            .is_ok()
        });
        assert!(!admitted, "a closed session scope must refuse the spawn");
        assert!(!ran, "a refused child must not run");
    }

    #[test]
    fn unscoped_hickory_spawn_from_a_retired_session_task_is_refused() {
        let _guard = lock();
        let (_, ran) = spawn_from_retired_session_task(|ran| {
            SessionRuntimeHandle { scope: None }.spawn_bg(async move {
                ran.store(true, std::sync::atomic::Ordering::Release);
            });
            true
        });
        assert!(!ran, "a background task of a closed session must not run");
    }

    #[test]
    fn block_on_from_current_thread_runtime_completes() {
        let _guard = lock();
        stop_runtime(Duration::from_secs(2));
        start_runtime().unwrap();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let result = rt.block_on(async { block_on(async { 7u8 }) });

        assert_eq!(result.unwrap(), 7);
        stop_runtime(Duration::from_secs(2));
    }
}
