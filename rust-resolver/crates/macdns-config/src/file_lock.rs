// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The exclusive lock that serializes every `state.json` writer: the Agent,
//! the App fallback and the store ops (`AGENTS.md`, `state.json` writes are
//! serialized through `state.json.lock`).
//!
//! The lock is `flock(LOCK_EX)` on `<state_path>.lock`, created with mode
//! `0600` when missing. Other processes see it through `flock`. Inside this
//! process it is reentrant per thread: a thread that holds the lock for a
//! path takes it again without blocking, any other thread waits. Two state
//! paths that resolve to the same lock file share one lock. Distinct lock
//! files never wait for each other.
//!
//! Refused, never repaired:
//! - a relative or empty path, or one without a file name;
//! - a missing parent directory, which is never created;
//! - a state path or a lock path that is a directory, and a lock path that is
//!   not a regular file (a FIFO, a socket, a device).
//!
//! Symlinks are followed: a lock path that is a symlink locks its target, and
//! the reentrancy key is the fully resolved path.
//!
//! The C exports hand out tokens instead of guards ([`acquire_token`],
//! [`release_token`]). A token releases one acquisition, from any thread.
//!
//! [`acquire_cancelable`] waits the same way but gives up when its caller
//! says the work no longer matters.

use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::ThreadId;
use std::time::Duration;

/// What went wrong, for callers that map a failure to an outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockErrorKind {
    /// Empty, relative, or without a file name.
    InvalidPath,
    /// The directory that would hold the lock file does not exist.
    MissingParent,
    /// The state path or the lock path is a directory.
    IsDirectory,
    /// The lock path exists and is not a regular file.
    NotRegularFile,
    /// `open`, `fstat`, `flock` or path resolution failed.
    Io,
    /// The token was never issued or was already released.
    UnknownToken,
    /// This platform has no `flock`.
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockError {
    pub kind: LockErrorKind,
    pub message: String,
}

impl LockError {
    fn new(kind: LockErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for LockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LockError {}

/// One held acquisition. Dropping it releases that acquisition, and the
/// `flock` once the thread's last acquisition for the path is gone.
#[derive(Debug)]
pub struct StateLockGuard {
    key: PathBuf,
    slot: Arc<LockSlot>,
}

impl StateLockGuard {
    /// The resolved lock file path.
    pub fn lock_path(&self) -> &Path {
        &self.key
    }
}

#[derive(Debug, Default)]
struct LockSlot {
    state: Mutex<SlotState>,
    released: Condvar,
}

#[derive(Debug, Default)]
struct SlotState {
    /// The thread that holds the lock and how many acquisitions it has.
    holder: Option<(ThreadId, usize)>,
    /// The descriptor holding the `flock`, present while `holder` is.
    file: Option<File>,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section here only moves plain values, so a panic in one
    // cannot leave the state half-written.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn registry() -> &'static Mutex<HashMap<PathBuf, Arc<LockSlot>>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, Arc<LockSlot>>>> = OnceLock::new();
    REGISTRY.get_or_init(Default::default)
}

/// `<state_path>.lock`, after checking the path is one this lock accepts.
pub fn lock_path_for(state_path: &Path) -> Result<PathBuf, LockError> {
    if !state_path.is_absolute() {
        return Err(LockError::new(
            LockErrorKind::InvalidPath,
            format!("state path {} is not absolute", state_path.display()),
        ));
    }
    if state_path.file_name().is_none() {
        return Err(LockError::new(
            LockErrorKind::InvalidPath,
            format!("state path {} names no file", state_path.display()),
        ));
    }
    let mut lock_path = OsString::from(state_path.as_os_str());
    lock_path.push(".lock");
    Ok(PathBuf::from(lock_path))
}

/// Why [`acquire_cancelable`] returned without the lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelableLockError {
    /// The probe answered `true` while the lock was held elsewhere.
    Cancelled,
    /// The path is refused or the lock cannot be taken, as in [`acquire`].
    Lock(LockError),
}

impl std::fmt::Display for CancelableLockError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cancelled => f.write_str("the wait for state.json.lock was cancelled"),
            Self::Lock(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for CancelableLockError {}

/// How an acquisition waits for a lock held elsewhere.
#[derive(Clone, Copy)]
enum Wait<'a> {
    Blocking,
    /// Asks `cancelled` every `poll` while the lock is held by another thread
    /// of this process or by another process.
    Cancelable {
        cancelled: &'a dyn Fn() -> bool,
        poll: Duration,
    },
}

/// Blocks until this thread holds the lock for `state_path`.
pub fn acquire(state_path: &Path) -> Result<StateLockGuard, LockError> {
    acquire_with(state_path, Wait::Blocking, true).map_err(|error| match error {
        CancelableLockError::Lock(error) => error,
        CancelableLockError::Cancelled => unreachable!("a blocking wait is never cancelled"),
    })
}

/// Blocks until this thread holds the sibling `.lock` file for `state_path`,
/// even when `state_path` itself is a directory.
///
/// Auxiliary files that share `license.json.lock` (such as the fail-closed
/// latch, trusted-time mark, and admission journal) must remain durable when
/// `license.json` itself has been replaced by a directory.
pub fn acquire_sibling_lock(state_path: &Path) -> Result<StateLockGuard, LockError> {
    acquire_with(state_path, Wait::Blocking, false).map_err(|error| match error {
        CancelableLockError::Lock(error) => error,
        CancelableLockError::Cancelled => unreachable!("a blocking wait is never cancelled"),
    })
}

/// [`acquire`] for a caller that must stop waiting when the work it locks for
/// no longer matters, such as a refresh worker whose session is being torn
/// down while another thread holds the lock (R11-H4).
///
/// A free lock, and a lock this thread already holds, are taken without
/// calling `cancelled`. While the lock is held elsewhere, `cancelled` is
/// called before each wait of `poll`, both while another thread of this
/// process holds it and while another process holds the `flock`. The first
/// `true` returns [`CancelableLockError::Cancelled`] and leaves the lock to
/// its holder and the threads queued behind it. `cancelled` runs with no
/// internal lock held, so it may take other locks.
pub fn acquire_cancelable(
    state_path: &Path,
    cancelled: &dyn Fn() -> bool,
    poll: Duration,
) -> Result<StateLockGuard, CancelableLockError> {
    acquire_with(state_path, Wait::Cancelable { cancelled, poll }, true)
}

fn acquire_with(
    state_path: &Path,
    wait: Wait<'_>,
    reject_dir_target: bool,
) -> Result<StateLockGuard, CancelableLockError> {
    let refused = CancelableLockError::Lock;
    let lock_path = lock_path_for(state_path).map_err(refused)?;
    if reject_dir_target && std::fs::metadata(state_path).is_ok_and(|m| m.is_dir()) {
        return Err(refused(LockError::new(
            LockErrorKind::IsDirectory,
            format!("state path {} is a directory", state_path.display()),
        )));
    }
    let parent = lock_path.parent().unwrap_or(Path::new("/"));
    if !parent.is_dir() {
        return Err(refused(LockError::new(
            LockErrorKind::MissingParent,
            format!("lock directory {} does not exist", parent.display()),
        )));
    }

    // Opening first resolves the key from a file that exists, so a lock path
    // that is a dangling symlink gets the same key before and after the
    // target is created.
    let file = sys::open_lock_file(&lock_path).map_err(refused)?;
    let key = std::fs::canonicalize(&lock_path).map_err(|error| {
        refused(LockError::new(
            LockErrorKind::Io,
            format!("cannot resolve {}: {error}", lock_path.display()),
        ))
    })?;

    let slot = Arc::clone(locked(registry()).entry(key.clone()).or_default());
    let me = std::thread::current().id();
    {
        let mut state = locked(&slot.state);
        loop {
            match state.holder.as_mut() {
                Some((holder, depth)) if *holder == me => {
                    *depth += 1;
                    drop(state);
                    return Ok(StateLockGuard { key, slot });
                }
                Some(_) => {}
                None => {
                    state.holder = Some((me, 1));
                    break;
                }
            }
            state = match wait {
                Wait::Blocking => slot
                    .released
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
                Wait::Cancelable { cancelled, poll } => {
                    drop(state);
                    if cancelled() {
                        drop(slot);
                        forget_idle_slot(&key);
                        return Err(CancelableLockError::Cancelled);
                    }
                    let state = locked(&slot.state);
                    if state.holder.is_none() {
                        state
                    } else {
                        slot.released
                            .wait_timeout(state, poll)
                            .unwrap_or_else(PoisonError::into_inner)
                            .0
                    }
                }
            };
        }
    }

    // Other threads wait on `holder`, so the in-process mutex is not held
    // while another process makes this `flock` wait.
    let flocked = match wait {
        Wait::Blocking => sys::lock_exclusive(&file, &key).map_err(refused),
        Wait::Cancelable { cancelled, poll } => loop {
            match sys::try_lock_exclusive(&file, &key) {
                Ok(true) => break Ok(()),
                Ok(false) if cancelled() => break Err(CancelableLockError::Cancelled),
                Ok(false) => std::thread::sleep(poll),
                Err(error) => break Err(refused(error)),
            }
        },
    };
    if let Err(error) = flocked {
        let mut state = locked(&slot.state);
        state.holder = None;
        drop(state);
        slot.released.notify_all();
        drop(slot);
        forget_idle_slot(&key);
        return Err(error);
    }
    locked(&slot.state).file = Some(file);
    Ok(StateLockGuard { key, slot })
}

impl Drop for StateLockGuard {
    fn drop(&mut self) {
        let mut slots = locked(registry());
        let mut state = locked(&self.slot.state);
        let Some((_, depth)) = state.holder.as_mut() else {
            return;
        };
        *depth -= 1;
        if *depth > 0 {
            return;
        }
        state.holder = None;
        // Closing the descriptor releases the `flock`.
        let file = state.file.take();
        drop(state);
        drop(file);
        self.slot.released.notify_all();
        // The registry and this guard are the only owners left: nobody holds
        // or waits for this path, and waiters clone the slot only under the
        // registry mutex held here.
        if Arc::strong_count(&self.slot) == 2 {
            slots.remove(&self.key);
        }
    }
}

/// Removes a slot nobody holds or waits for.
fn forget_idle_slot(key: &Path) {
    let mut slots = locked(registry());
    if let Some(slot) = slots.get(key) {
        if Arc::strong_count(slot) == 1 && locked(&slot.state).holder.is_none() {
            slots.remove(key);
        }
    }
}

fn tokens() -> &'static Mutex<HashMap<i64, StateLockGuard>> {
    static TOKENS: OnceLock<Mutex<HashMap<i64, StateLockGuard>>> = OnceLock::new();
    TOKENS.get_or_init(Default::default)
}

/// [`acquire`] for the C ABI: the guard is kept here and a positive token
/// stands for it. Tokens are never reused.
pub fn acquire_token(state_path: &Path) -> Result<i64, LockError> {
    static NEXT_TOKEN: AtomicI64 = AtomicI64::new(1);
    let guard = acquire(state_path)?;
    let token = NEXT_TOKEN.fetch_add(1, Ordering::Relaxed);
    locked(tokens()).insert(token, guard);
    Ok(token)
}

/// Releases the acquisition `token` stands for.
pub fn release_token(token: i64) -> Result<(), LockError> {
    let guard = locked(tokens()).remove(&token);
    match guard {
        // Dropped after the token table is unlocked.
        Some(guard) => {
            drop(guard);
            Ok(())
        }
        None => Err(LockError::new(
            LockErrorKind::UnknownToken,
            format!("lock token {token} is not held"),
        )),
    }
}

#[cfg(unix)]
mod sys {
    use super::{LockError, LockErrorKind};
    use std::fs::{File, OpenOptions};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;

    pub(super) fn open_lock_file(path: &Path) -> Result<File, LockError> {
        // O_NONBLOCK keeps `open` from waiting on a FIFO planted at the path.
        // `flock` blocking is governed by LOCK_NB alone.
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)
            .map_err(|error| {
                let kind = if error.raw_os_error() == Some(libc::EISDIR) {
                    LockErrorKind::IsDirectory
                } else {
                    LockErrorKind::Io
                };
                LockError::new(kind, format!("cannot open {}: {error}", path.display()))
            })?;
        let metadata = file.metadata().map_err(|error| {
            LockError::new(
                LockErrorKind::Io,
                format!("cannot stat {}: {error}", path.display()),
            )
        })?;
        if !metadata.is_file() {
            return Err(LockError::new(
                LockErrorKind::NotRegularFile,
                format!("{} is not a regular file", path.display()),
            ));
        }
        Ok(file)
    }

    /// `flock(LOCK_EX | LOCK_NB)`: `Ok(false)` while another open file
    /// description holds the lock.
    pub(super) fn try_lock_exclusive(file: &File, path: &Path) -> Result<bool, LockError> {
        loop {
            // SAFETY: `file` owns a valid descriptor for the whole call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(true);
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EINTR) => continue,
                Some(code) if code == libc::EWOULDBLOCK => return Ok(false),
                _ => {
                    return Err(LockError::new(
                        LockErrorKind::Io,
                        format!("flock failed for {}: {error}", path.display()),
                    ))
                }
            }
        }
    }

    pub(super) fn lock_exclusive(file: &File, path: &Path) -> Result<(), LockError> {
        loop {
            // SAFETY: `file` owns a valid descriptor for the whole call.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(LockError::new(
                    LockErrorKind::Io,
                    format!("flock failed for {}: {error}", path.display()),
                ));
            }
        }
    }
}

#[cfg(not(unix))]
mod sys {
    use super::{LockError, LockErrorKind};
    use std::fs::File;
    use std::path::Path;

    pub(super) fn open_lock_file(path: &Path) -> Result<File, LockError> {
        Err(LockError::new(
            LockErrorKind::Unsupported,
            format!("cannot lock {}: no flock on this platform", path.display()),
        ))
    }

    pub(super) fn lock_exclusive(_: &File, path: &Path) -> Result<(), LockError> {
        open_lock_file(path).map(drop)
    }

    pub(super) fn try_lock_exclusive(_: &File, path: &Path) -> Result<bool, LockError> {
        open_lock_file(path).map(|_| false)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A fresh directory under the system temp dir, removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            static COUNTER: AtomicI64 = AtomicI64::new(0);
            let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "macdns-config-lock-{name}-{}-{unique}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create temp dir");
            Self(std::fs::canonicalize(&path).expect("canonical temp dir"))
        }

        fn state(&self) -> PathBuf {
            self.0.join("state.json")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Whether another open file description can take the `flock` now, the
    /// way a second process would see it.
    fn lockable_elsewhere(lock_path: &Path) -> bool {
        let file = File::options()
            .read(true)
            .write(true)
            .open(lock_path)
            .expect("open lock file");
        // SAFETY: valid descriptor owned by `file`.
        let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
        if taken {
            // SAFETY: as above.
            unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        }
        taken
    }

    #[test]
    fn creates_the_lock_file_with_mode_0600_and_holds_flock() {
        let dir = TempDir::new("mode");
        let guard = acquire(&dir.state()).expect("lock");
        let lock_path = dir.0.join("state.json.lock");
        assert_eq!(guard.lock_path(), lock_path);
        let mode = std::fs::metadata(&lock_path)
            .expect("lock file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(!dir.state().exists(), "locking never creates state.json");
        assert!(!lockable_elsewhere(&lock_path), "flock must be held");
        drop(guard);
        assert!(lockable_elsewhere(&lock_path), "flock must be released");
    }

    #[test]
    fn keeps_the_mode_of_an_existing_lock_file() {
        let dir = TempDir::new("existing");
        let lock_path = dir.0.join("state.json.lock");
        std::fs::write(&lock_path, b"").expect("create");
        std::fs::set_permissions(&lock_path, std::fs::Permissions::from_mode(0o644))
            .expect("chmod");
        drop(acquire(&dir.state()).expect("lock"));
        let mode = std::fs::metadata(&lock_path)
            .expect("lock file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o644);
    }

    #[test]
    fn is_reentrant_on_the_same_thread() {
        let dir = TempDir::new("reentrant");
        let lock_path = dir.0.join("state.json.lock");
        let outer = acquire(&dir.state()).expect("outer");
        let inner = acquire(&dir.state()).expect("inner must not deadlock");
        drop(outer);
        assert!(
            !lockable_elsewhere(&lock_path),
            "the inner acquisition still holds the flock"
        );
        drop(inner);
        assert!(lockable_elsewhere(&lock_path));
    }

    #[test]
    fn another_thread_waits_for_the_holder() {
        let dir = TempDir::new("threads");
        let state = dir.state();
        let guard = acquire(&state).expect("lock");
        let (sender, receiver) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let guard = acquire(&state).expect("lock on the other thread");
            sender.send(()).expect("send");
            drop(guard);
        });
        assert_eq!(
            receiver.recv_timeout(Duration::from_millis(200)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the second thread must wait"
        );
        drop(guard);
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("the second thread gets the lock after release");
        waiter.join().expect("waiter");
    }

    #[test]
    fn distinct_lock_files_do_not_serialize() {
        let first = TempDir::new("distinct-a");
        let second = TempDir::new("distinct-b");
        let guard = acquire(&first.state()).expect("first");
        let other = second.state();
        let elsewhere = first.0.join("license.json");
        let handle = std::thread::spawn(move || {
            drop(acquire(&other).expect("unrelated directory"));
            drop(acquire(&elsewhere).expect("unrelated file in the same directory"));
        });
        handle.join().expect("must not wait for the first lock");
        drop(guard);
    }

    #[test]
    fn a_symlinked_lock_file_shares_its_targets_lock() {
        let dir = TempDir::new("symlink");
        let real_dir = dir.0.join("real");
        std::fs::create_dir(&real_dir).expect("mkdir");
        let alias_dir = dir.0.join("alias");
        std::os::unix::fs::symlink(&real_dir, &alias_dir).expect("dir symlink");

        // A symlinked parent directory resolves to the same lock.
        let guard = acquire(&real_dir.join("state.json")).expect("real");
        assert_eq!(guard.lock_path(), real_dir.join("state.json.lock"));
        let via_alias = acquire(&alias_dir.join("state.json")).expect("reentrant via alias");
        assert_eq!(via_alias.lock_path(), guard.lock_path());

        // A lock path that is itself a symlink locks its target.
        let other = dir.0.join("other.json");
        std::os::unix::fs::symlink(
            real_dir.join("state.json.lock"),
            dir.0.join("other.json.lock"),
        )
        .expect("file symlink");
        let via_link = acquire(&other).expect("reentrant via file symlink");
        assert_eq!(via_link.lock_path(), guard.lock_path());

        let state = alias_dir.join("state.json");
        let (sender, receiver) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let guard = acquire(&state).expect("lock on the other thread");
            sender.send(()).expect("send");
            drop(guard);
        });
        drop(guard);
        drop(via_alias);
        assert_eq!(
            receiver.recv_timeout(Duration::from_millis(200)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the alias is the same lock, still held through the file symlink"
        );
        drop(via_link);
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("released");
        waiter.join().expect("waiter");
    }

    #[test]
    fn a_dangling_symlinked_lock_file_is_created_at_its_target() {
        let dir = TempDir::new("dangling");
        let target = dir.0.join("target.lock");
        std::os::unix::fs::symlink(&target, dir.0.join("state.json.lock")).expect("symlink");
        let guard = acquire(&dir.state()).expect("lock");
        assert_eq!(guard.lock_path(), target);
        assert!(target.is_file());
    }

    #[test]
    fn never_creates_a_missing_parent_directory() {
        let dir = TempDir::new("parent");
        let missing = dir.0.join("missing");
        let error = acquire(&missing.join("state.json")).expect_err("must refuse");
        assert_eq!(error.kind, LockErrorKind::MissingParent);
        assert!(!missing.exists(), "the parent must not be created");
    }

    #[test]
    fn a_directory_is_refused() {
        let dir = TempDir::new("directory");
        std::fs::create_dir(dir.state()).expect("state.json as a directory");
        let error = acquire(&dir.state()).expect_err("state path is a directory");
        assert_eq!(error.kind, LockErrorKind::IsDirectory);
        assert!(!dir.0.join("state.json.lock").exists());

        let other = dir.0.join("other.json");
        std::fs::create_dir(dir.0.join("other.json.lock")).expect("lock path as a directory");
        let error = acquire(&other).expect_err("lock path is a directory");
        assert_eq!(error.kind, LockErrorKind::IsDirectory);
    }

    #[test]
    fn a_lock_path_that_is_not_a_regular_file_is_refused() {
        let dir = TempDir::new("fifo");
        let lock_path = dir.0.join("state.json.lock");
        let c_path =
            std::ffi::CString::new(lock_path.as_os_str().as_encoded_bytes()).expect("path");
        // SAFETY: valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let error = acquire(&dir.state()).expect_err("FIFO");
        assert_eq!(error.kind, LockErrorKind::NotRegularFile);
    }

    #[test]
    fn invalid_paths_are_refused() {
        for path in ["", "state.json", "relative/state.json", "/"] {
            let error = acquire(Path::new(path)).expect_err(path);
            assert_eq!(error.kind, LockErrorKind::InvalidPath, "{path:?}");
        }
    }

    #[test]
    fn an_idle_lock_leaves_no_slot_behind() {
        let dir = TempDir::new("cleanup");
        let guard = acquire(&dir.state()).expect("lock");
        let key = guard.lock_path().to_owned();
        assert!(locked(registry()).contains_key(&key));
        drop(guard);
        assert!(
            !locked(registry()).contains_key(&key),
            "an idle lock is forgotten"
        );
    }

    #[test]
    fn tokens_release_one_acquisition_each_and_only_once() {
        let dir = TempDir::new("tokens");
        let lock_path = dir.0.join("state.json.lock");
        let outer = acquire_token(&dir.state()).expect("outer");
        let inner = acquire_token(&dir.state()).expect("inner");
        assert!(outer > 0 && inner > outer, "tokens are positive and fresh");
        release_token(outer).expect("release outer");
        assert!(!lockable_elsewhere(&lock_path));
        assert_eq!(
            release_token(outer).expect_err("double release").kind,
            LockErrorKind::UnknownToken
        );
        // A token is a capability: it may be released from another thread.
        std::thread::spawn(move || release_token(inner).expect("release inner"))
            .join()
            .expect("thread");
        assert!(lockable_elsewhere(&lock_path));
        for bogus in [0, -1, i64::MAX] {
            assert_eq!(
                release_token(bogus).expect_err("never issued").kind,
                LockErrorKind::UnknownToken
            );
        }
    }

    #[test]
    fn a_held_flock_from_another_open_blocks_until_released() {
        let dir = TempDir::new("process");
        let lock_path = dir.0.join("state.json.lock");
        std::fs::write(&lock_path, b"").expect("create");
        // Another open file description stands in for another process.
        let foreign = File::options()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open");
        // SAFETY: valid descriptor owned by `foreign`.
        assert_eq!(
            unsafe { libc::flock(foreign.as_raw_fd(), libc::LOCK_EX) },
            0
        );

        let state = dir.state();
        let (sender, receiver) = mpsc::channel();
        let waiter = std::thread::spawn(move || {
            let guard = acquire(&state).expect("lock after the foreign holder");
            sender.send(()).expect("send");
            drop(guard);
        });
        assert_eq!(
            receiver.recv_timeout(Duration::from_millis(200)),
            Err(mpsc::RecvTimeoutError::Timeout),
            "the foreign flock must make acquire wait"
        );
        drop(foreign);
        receiver
            .recv_timeout(Duration::from_secs(10))
            .expect("acquired");
        waiter.join().expect("waiter");
    }

    const POLL: Duration = Duration::from_millis(5);

    /// `acquire_cancelable` on another thread, with the flag that cancels it.
    /// The receiver gets the outcome, the lock already released.
    fn cancelable_waiter(
        state: PathBuf,
    ) -> (
        Arc<std::sync::atomic::AtomicBool>,
        mpsc::Receiver<Result<(), CancelableLockError>>,
        std::thread::JoinHandle<()>,
    ) {
        let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&cancelled);
        let (sender, receiver) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let outcome = acquire_cancelable(&state, &|| flag.load(Ordering::SeqCst), POLL);
            sender.send(outcome.map(drop)).expect("send");
        });
        (cancelled, receiver, handle)
    }

    fn assert_still_waiting(receiver: &mpsc::Receiver<Result<(), CancelableLockError>>) {
        assert_eq!(
            receiver.recv_timeout(Duration::from_millis(150)).err(),
            Some(mpsc::RecvTimeoutError::Timeout),
            "the cancelable acquire must wait for the holder"
        );
    }

    #[test]
    fn a_free_lock_is_taken_without_asking_the_probe() {
        let dir = TempDir::new("cancelable-free");
        let lock_path = dir.0.join("state.json.lock");
        let guard = acquire_cancelable(&dir.state(), &|| true, POLL).expect("a free lock");
        assert!(!lockable_elsewhere(&lock_path), "flock must be held");
        drop(guard);
        assert!(lockable_elsewhere(&lock_path));
    }

    #[test]
    fn a_cancelable_acquire_is_reentrant_on_the_holding_thread() {
        let dir = TempDir::new("cancelable-reentrant");
        let outer = acquire(&dir.state()).expect("outer");
        let inner = acquire_cancelable(&dir.state(), &|| true, POLL).expect("reentrant");
        drop(outer);
        assert!(!lockable_elsewhere(&dir.0.join("state.json.lock")));
        drop(inner);
    }

    #[test]
    fn cancelling_the_in_process_wait_leaves_the_holder_alone() {
        let dir = TempDir::new("cancel-slot");
        let lock_path = dir.0.join("state.json.lock");
        let guard = acquire(&dir.state()).expect("holder");
        let key = guard.lock_path().to_owned();
        let (cancelled, receiver, handle) = cancelable_waiter(dir.state());
        assert_still_waiting(&receiver);

        cancelled.store(true, Ordering::SeqCst);
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("returns"),
            Err(CancelableLockError::Cancelled)
        );
        handle.join().expect("waiter");
        assert!(
            !lockable_elsewhere(&lock_path),
            "the holder keeps the flock"
        );

        drop(guard);
        assert!(lockable_elsewhere(&lock_path));
        assert!(
            !locked(registry()).contains_key(&key),
            "a cancelled wait leaves no slot behind"
        );
        drop(acquire(&dir.state()).expect("the lock is usable after a cancel"));
    }

    #[test]
    fn a_waiter_that_is_not_cancelled_gets_the_lock_on_release() {
        let dir = TempDir::new("cancelable-release");
        let guard = acquire(&dir.state()).expect("holder");
        let (_cancelled, receiver, handle) = cancelable_waiter(dir.state());
        assert_still_waiting(&receiver);
        drop(guard);
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("returns"),
            Ok(())
        );
        handle.join().expect("waiter");
    }

    #[test]
    fn cancelling_the_flock_wait_releases_the_in_process_slot() {
        let dir = TempDir::new("cancel-flock");
        let lock_path = dir.0.join("state.json.lock");
        std::fs::write(&lock_path, b"").expect("create");
        let foreign = File::options()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open");
        // SAFETY: valid descriptor owned by `foreign`.
        assert_eq!(
            unsafe { libc::flock(foreign.as_raw_fd(), libc::LOCK_EX) },
            0
        );
        let (cancelled, receiver, handle) = cancelable_waiter(dir.state());
        assert_still_waiting(&receiver);

        // A blocking acquire queued behind the cancelled one must not be
        // left waiting on a slot nobody holds.
        let state = dir.state();
        let (queued_sender, queued) = mpsc::channel();
        let queued_handle = std::thread::spawn(move || {
            let guard = acquire(&state).expect("queued acquire");
            queued_sender.send(()).expect("send");
            drop(guard);
        });
        cancelled.store(true, Ordering::SeqCst);
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("returns"),
            Err(CancelableLockError::Cancelled)
        );
        handle.join().expect("waiter");

        drop(foreign);
        queued
            .recv_timeout(Duration::from_secs(10))
            .expect("the queued acquire gets the lock");
        queued_handle.join().expect("queued");
        assert!(lockable_elsewhere(&lock_path));
    }

    #[test]
    fn errors_of_the_path_are_lock_errors() {
        let error = acquire_cancelable(Path::new("state.json"), &|| false, POLL)
            .expect_err("relative path");
        assert!(matches!(
            error,
            CancelableLockError::Lock(LockError {
                kind: LockErrorKind::InvalidPath,
                ..
            })
        ));
    }

    const HOLDER_ENV: &str = "MACDNS_CONFIG_TEST_FLOCK_HOLDER";
    const HOLDER_READY: &str = "macdns-flock-held";

    /// The child of `a_second_process_holding_the_flock`: holds `flock` on
    /// the path in `HOLDER_ENV` until its stdin closes.
    #[test]
    #[ignore = "run only as the child process of another test"]
    fn flock_holder_child() {
        let Some(path) = std::env::var_os(HOLDER_ENV) else {
            return;
        };
        let file = File::options()
            .read(true)
            .write(true)
            .open(path)
            .expect("open");
        // SAFETY: valid descriptor owned by `file`.
        assert_eq!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) }, 0);
        println!("{HOLDER_READY}");
        let mut rest = Vec::new();
        let _ = std::io::Read::read_to_end(&mut std::io::stdin(), &mut rest);
        drop(file);
    }

    #[test]
    fn a_second_process_holding_the_flock() {
        use std::io::BufRead;
        use std::process::{Command, Stdio};

        let dir = TempDir::new("process-holder");
        let lock_path = dir.0.join("state.json.lock");
        std::fs::write(&lock_path, b"").expect("create");
        let mut child = Command::new(std::env::current_exe().expect("test binary"))
            .args([
                "--exact",
                "file_lock::tests::flock_holder_child",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HOLDER_ENV, &lock_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn the holder");
        let stdout = std::io::BufReader::new(child.stdout.take().expect("stdout"));
        let ready = stdout
            .lines()
            .map_while(Result::ok)
            .any(|line| line.contains(HOLDER_READY));
        assert!(ready, "the child must report the flock it holds");

        let (cancelled, receiver, handle) = cancelable_waiter(dir.state());
        assert_still_waiting(&receiver);
        cancelled.store(true, Ordering::SeqCst);
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(5))
                .expect("returns"),
            Err(CancelableLockError::Cancelled)
        );
        handle.join().expect("waiter");

        let (_cancelled, receiver, handle) = cancelable_waiter(dir.state());
        assert_still_waiting(&receiver);
        drop(child.stdin.take());
        assert_eq!(
            receiver
                .recv_timeout(Duration::from_secs(10))
                .expect("returns"),
            Ok(()),
            "the lock is taken once the other process lets it go"
        );
        handle.join().expect("waiter");
        child.wait().expect("child exits");
    }
}
