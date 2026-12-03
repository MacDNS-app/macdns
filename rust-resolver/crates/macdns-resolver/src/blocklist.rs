// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use crate::lmdb::containment::{
    open_trusted_blocklists_root, revalidate_named_ancestry, VerifiedDirChain, VerifiedEnvIdentity,
};
use crate::lmdb::{
    AllowlistDb, BlockAction, BlockMatch, BlocklistConfig, BlocklistDb, BlocklistError, DomainName,
    MultiCategoryDb,
};
use arc_swap::ArcSwap;
use hickory_proto::rr::RecordType;
use std::collections::{BTreeSet, HashMap};
use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Per-path cache of `Arc<BlocklistDb>`. `heed::Env` (LMDB) refuses to reopen
/// a path while a previous `Env` for it is still alive in this process, and
/// `BlocklistDb::open` fails with "environment already open in this program"
/// until the old `Arc` drops. Reusing one canonical `Arc` per path across
/// rebuilds avoids that second open.
///
/// Runtime metadata (`tag`/`action`) lives in each `MultiCategoryDb`
/// snapshot, not in this cache, so settings reloads apply immediately even
/// when the LMDB handle itself is reused.
struct CachedDb {
    db: Arc<BlocklistDb>,
    /// The env's ancestry, directory, `data.mdb` and `lock.mdb` as they were
    /// after `heed::open`, read without following symlinks. A handle is reused
    /// only while a fresh `fstatat` capture equals it, so reuse never opens
    /// `lock.mdb` and a manual or legacy in-place swap reopens instead.
    identity: VerifiedEnvIdentity,
}

static DB_CACHE: OnceLock<Mutex<HashMap<PathBuf, CachedDb>>> = OnceLock::new();

fn db_cache() -> &'static Mutex<HashMap<PathBuf, CachedDb>> {
    DB_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Returns the env `env_name` inside `chain` from the held `cache`, reusing
/// the cached handle while its [`VerifiedEnvIdentity`] still matches what
/// `fstatat` reads now. The flag is `true` for a reused handle.
///
/// A reuse opens nothing, so a second configure or reload while the first
/// snapshot holds the env never reaches `heed`'s "environment already open"
/// refusal. A new open is checked before and after `heed::open`, which only
/// takes a path: any symlink, non-regular file or swap in the ancestry, the
/// env directory, `data.mdb` or `lock.mdb` is `Containment`. A missing env or
/// `data.mdb` is `Io` with `ErrorKind::NotFound`.
fn open_or_reuse_in(
    cache: &mut HashMap<PathBuf, CachedDb>,
    chain: &VerifiedDirChain,
    env_name: &OsStr,
) -> crate::lmdb::Result<(Arc<BlocklistDb>, bool)> {
    let path = chain.path().join(env_name);
    let before = match cached_or_fresh_identity(cache, chain, env_name)? {
        CacheLookup::Hit(db) => return Ok((db, true)),
        CacheLookup::Miss(before) => before,
    };
    let (db, after) = open_verified(chain, env_name, &before)?;
    let db = Arc::new(db);
    cache.insert(
        path,
        CachedDb {
            db: db.clone(),
            identity: after,
        },
    );
    Ok((db, false))
}

enum CacheLookup {
    Hit(Arc<BlocklistDb>),
    /// No usable cached handle. Carries the identity read before the open.
    Miss(VerifiedEnvIdentity),
}

/// Reads the env's identity with `fstatat` and returns the cached handle when
/// it was verified at that same identity. A cached handle whose env changed
/// on disk is evicted, so the caller opens the new one.
fn cached_or_fresh_identity(
    cache: &mut HashMap<PathBuf, CachedDb>,
    chain: &VerifiedDirChain,
    env_name: &OsStr,
) -> crate::lmdb::Result<CacheLookup> {
    let path = chain.path().join(env_name);
    let before = VerifiedEnvIdentity::capture(chain, env_name)?;
    if let Some(cached) = cache.get(&path) {
        if cached.identity == before {
            return Ok(CacheLookup::Hit(cached.db.clone()));
        }
        // The previous snapshot keeps its own `Arc` until the next publish
        // drains in-flight `decide()` calls, so dropping the entry is enough
        // to make the new env the source of truth after the swap.
        log::info!(
            "blocklist env {} changed on disk, reopening",
            path.display()
        );
        cache.remove(&path);
    }
    Ok(CacheLookup::Miss(before))
}

/// Opens the env `env_name` and checks that `heed`, which only takes a path,
/// opened the env `before` describes: any swap of the ancestry, the env
/// directory, `data.mdb` or `lock.mdb` in between is `Containment`.
fn open_verified(
    chain: &VerifiedDirChain,
    env_name: &OsStr,
    before: &VerifiedEnvIdentity,
) -> crate::lmdb::Result<(BlocklistDb, VerifiedEnvIdentity)> {
    let path = chain.path().join(env_name);
    let db = BlocklistDb::open(&path)?;
    let after = VerifiedEnvIdentity::capture(chain, env_name)?;
    let lock_kept = before.lock.is_none_or(|lock| after.lock == Some(lock));
    if after.ancestry != before.ancestry
        || after.env != before.env
        || after.data != before.data
        || after.lock.is_none()
        || !lock_kept
    {
        return Err(BlocklistError::Containment(format!(
            "blocklist env {} was replaced while it was opened",
            path.display()
        )));
    }
    Ok((db, after))
}

/// Checks that the env `env_name` inside `dir` is one LMDB accepts, for a
/// refresh deciding whether `.current` may name it.
///
/// It runs under the `DB_CACHE` lock, the innermost lock, so it never opens
/// an env while a reload is opening the same one: `heed` refuses a second
/// open of a live path without reading it, and that refusal would keep a
/// reload back. A cached handle counts only while its verified identity
/// equals what `fstatat` reads now. Otherwise the env is opened, checked and
/// closed again, and a refusal to open is an error, never a pass.
pub(crate) fn verify_env_in(dir: &VerifiedDirChain, env_name: &OsStr) -> crate::lmdb::Result<()> {
    let mut cache = db_cache().lock().unwrap_or_else(|p| p.into_inner());
    match cached_or_fresh_identity(&mut cache, dir, env_name)? {
        CacheLookup::Hit(_) => Ok(()),
        CacheLookup::Miss(before) => open_verified(dir, env_name, &before).map(drop),
    }
}

/// The verified directory holding `db_path` and the env's name inside it.
/// `db_path` must lie under `blocklists_dir` and every component in between
/// is opened with `O_NOFOLLOW`.
fn env_location(
    blocklists_dir: &Path,
    db_path: &Path,
) -> crate::lmdb::Result<(VerifiedDirChain, OsString)> {
    let (Some(parent), Some(Component::Normal(env_name))) =
        (db_path.parent(), db_path.components().next_back())
    else {
        return Err(BlocklistError::Containment(format!(
            "blocklist db path {} must end in a plain name",
            db_path.display()
        )));
    };
    let rel = parent.strip_prefix(blocklists_dir).map_err(|_| {
        BlocklistError::Containment(format!(
            "blocklist db path {} is outside {}",
            db_path.display(),
            blocklists_dir.display()
        ))
    })?;
    let chain = open_trusted_blocklists_root(blocklists_dir, false)?.descend(rel, false)?;
    Ok((chain, env_name.to_os_string()))
}

fn is_not_found(error: &BlocklistError) -> bool {
    matches!(error, BlocklistError::Io(io) if io.kind() == std::io::ErrorKind::NotFound)
}

#[derive(Debug, Clone, Copy)]
pub enum BlockDecision {
    Allow,
    AddressA(Ipv4Addr),
    AddressAAAA(Ipv6Addr),
    Nxdomain,
    Nodata,
}

static BLOCKLIST: OnceLock<ArcSwap<MultiCategoryDb>> = OnceLock::new();
static BLOCKLIST_PUBLISH_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn publish_lock() -> std::sync::MutexGuard<'static, ()> {
    BLOCKLIST_PUBLISH_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}
/// The open allowlist env with the identity it was verified at. Every
/// management write checks the identity again under `ALLOWLIST_INIT_LOCK`,
/// because a held env keeps writing to a directory that was moved away.
struct CachedAllowlist {
    db: Arc<AllowlistDb>,
    root: VerifiedDirChain,
    env_name: OsString,
    identity: VerifiedEnvIdentity,
}

impl std::ops::Deref for CachedAllowlist {
    type Target = AllowlistDb;

    fn deref(&self) -> &AllowlistDb {
        &self.db
    }
}

static ALLOWLIST: OnceLock<ArcSwap<Option<Arc<CachedAllowlist>>>> = OnceLock::new();
static ALLOWLIST_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
/// Path set by the host (`blocklist::set_allowlist_path`) so the allowlist opens
/// lazily on the first add/remove/list call. That must work while the
/// resolver is stopped, because the Preferences allowlist UI works before
/// start.
static ALLOWLIST_PATH: OnceLock<std::sync::Mutex<Option<PathBuf>>> = OnceLock::new();

fn allowlist_slot() -> &'static ArcSwap<Option<Arc<CachedAllowlist>>> {
    ALLOWLIST.get_or_init(|| ArcSwap::from_pointee(None))
}

fn allowlist_path_slot() -> &'static std::sync::Mutex<Option<PathBuf>> {
    ALLOWLIST_PATH.get_or_init(|| std::sync::Mutex::new(None))
}

fn allowlist_init_lock() -> &'static Mutex<()> {
    ALLOWLIST_INIT_LOCK.get_or_init(|| Mutex::new(()))
}

/// Times a filtering database was unusable and the resolver answered anyway.
/// No FFI accessor exports it yet. It is the single accounting point, so an
/// export needs one line.
static FILTERING_DEGRADED: AtomicU64 = AtomicU64::new(0);
/// Rate-limit anchor for degraded logging, so a broken database on the query
/// hot path cannot fill the log.
static DEGRADED_LOG_ANCHOR: Mutex<Option<Instant>> = Mutex::new(None);
const DEGRADED_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Records one fail-open event on the filtering plane: an allowlist that
/// cannot be opened or read, or a blocklist category whose lookup failed.
/// Filtering degrades and DNS keeps answering.
pub(crate) fn note_filtering_degraded(source: &str, err: &str) {
    FILTERING_DEGRADED.fetch_add(1, Ordering::Relaxed);
    let mut anchor = DEGRADED_LOG_ANCHOR
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let due = anchor.is_none_or(|at| at.elapsed() >= DEGRADED_LOG_INTERVAL);
    if !due {
        return;
    }
    *anchor = Some(Instant::now());
    drop(anchor);
    log::warn!(
        "filtering degraded ({} total): {} unusable, failing open: {}",
        FILTERING_DEGRADED.load(Ordering::Relaxed),
        source,
        err
    );
}

/// `AllowlistDb::open` sets up a write transaction, so retrying it on every
/// query turns one broken database into a per-query cost. Failed opens back
/// off exponentially from `ALLOWLIST_BACKOFF_BASE` to `ALLOWLIST_BACKOFF_MAX`
/// and are cleared by a successful open or a path change.
const ALLOWLIST_BACKOFF_BASE: Duration = Duration::from_secs(5);
const ALLOWLIST_BACKOFF_MAX: Duration = Duration::from_secs(60);

struct AllowlistOpenFailure {
    at: Instant,
    consecutive: u32,
}

static ALLOWLIST_OPEN_FAILURE: Mutex<Option<AllowlistOpenFailure>> = Mutex::new(None);

fn allowlist_failure_slot() -> std::sync::MutexGuard<'static, Option<AllowlistOpenFailure>> {
    ALLOWLIST_OPEN_FAILURE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn allowlist_backoff_window(consecutive: u32) -> Duration {
    ALLOWLIST_BACKOFF_BASE
        .saturating_mul(1u32 << consecutive.saturating_sub(1).min(5))
        .min(ALLOWLIST_BACKOFF_MAX)
}

fn allowlist_backoff_active() -> bool {
    match allowlist_failure_slot().as_ref() {
        Some(f) => f.at.elapsed() < allowlist_backoff_window(f.consecutive),
        None => false,
    }
}

fn record_allowlist_open_failure() {
    let mut slot = allowlist_failure_slot();
    let consecutive = slot.as_ref().map_or(0, |f| f.consecutive).saturating_add(1);
    *slot = Some(AllowlistOpenFailure {
        at: Instant::now(),
        consecutive,
    });
}

fn clear_allowlist_open_failure() {
    *allowlist_failure_slot() = None;
}

/// Does not open the LMDB env. It opens lazily on first use, so the host can
/// call this before `dns_configure_blocklist`.
pub fn set_allowlist_path(path: &Path) {
    let _init = allowlist_init_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let new_path = path.to_path_buf();
    let mut guard = allowlist_path_slot()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let changed = guard.as_ref() != Some(&new_path);
    *guard = Some(new_path);
    drop(guard);
    if changed {
        allowlist_slot().store(Arc::new(None));
        clear_allowlist_open_failure();
    }
}

/// Return a live `Arc<AllowlistDb>`, opening it lazily from the path set
/// via `set_allowlist_path` when the env is not yet populated. Returns
/// `None` when no path was ever registered.
///
/// Management intent (Preferences add/remove/list): always attempts the open
/// so a user-driven action surfaces the real error and a repaired database is
/// picked up immediately. The DNS hot path must use `allowlist_for_query`,
/// which honours the failure backoff and never returns an error.
pub fn get_or_open_allowlist() -> Result<Option<Arc<AllowlistDb>>, String> {
    if let Some(existing) = allowlist_slot().load().as_ref().clone() {
        return Ok(Some(existing.db.clone()));
    }
    let _init = allowlist_init_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    open_allowlist_locked()
        .map(|cached| cached.map(|cached| cached.db.clone()))
        .map_err(|e| e.to_string())
}

/// The cached allowlist, or a cold open through the containment checks.
/// Callers hold `ALLOWLIST_INIT_LOCK`.
fn open_allowlist_locked() -> crate::lmdb::Result<Option<Arc<CachedAllowlist>>> {
    let slot = allowlist_slot();
    if let Some(existing) = slot.load().as_ref().clone() {
        return Ok(Some(existing));
    }
    let path = {
        let guard = allowlist_path_slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        guard.clone()
    };
    let Some(path) = path else {
        return Ok(None);
    };
    let cached = match open_allowlist_env(&path) {
        Ok(cached) => cached,
        Err(e) => {
            record_allowlist_open_failure();
            return Err(e);
        }
    };
    clear_allowlist_open_failure();
    let cached = Arc::new(cached);
    slot.store(Arc::new(Some(cached.clone())));
    log::info!("allowlist lazy-opened at {}", path.display());
    Ok(Some(cached))
}

/// The allowlist env for a management write: opened cold, or the cached env
/// after its ancestry and `(root, env, data.mdb, lock.mdb)` identities are
/// read again. A cached env that moved, or a symlink now standing at
/// `blocklists/` or `allowlist.db`, evicts the handle and is `Containment`,
/// so the write never lands in a directory outside the tree. Callers hold
/// `ALLOWLIST_INIT_LOCK` until the write commits.
fn verified_allowlist_for_write() -> crate::lmdb::Result<Arc<AllowlistDb>> {
    let slot = allowlist_slot();
    let cached = match slot.load().as_ref().clone() {
        Some(cached) => {
            let checked = revalidate_named_ancestry(
                &cached.root,
                Some((cached.env_name.as_os_str(), cached.identity.env)),
                cached.identity.env_files(),
            );
            if let Err(error) = checked {
                slot.store(Arc::new(None));
                log::error!(
                    "allowlist {} left the trusted tree, handle evicted: {}",
                    cached.root.path().join(&cached.env_name).display(),
                    error
                );
                return Err(error);
            }
            cached
        }
        None => open_allowlist_locked()?
            .ok_or_else(|| BlocklistError::Config("allowlist path is not configured".to_owned()))?,
    };
    Ok(cached.db.clone())
}

/// Replaces the allowlist with `domains` in one write transaction on a
/// verified env (see `verified_allowlist_for_write`).
pub(crate) fn replace_allowlist_verified(domains: &[DomainName]) -> crate::lmdb::Result<()> {
    let _init = allowlist_init_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    verified_allowlist_for_write()?.replace_domains(domains)
}

/// What `sync_allowlist_from_state` did.
#[derive(Debug)]
pub(crate) enum AllowlistSyncOutcome {
    /// LMDB holds the enabled entries of `state.json`. Both lists are sorted,
    /// and both are empty when the set was unchanged.
    Synced {
        added: Vec<String>,
        removed: Vec<String>,
    },
    /// Nothing was written. LMDB keeps its previous contents.
    Refused(AllowlistSyncRefusal),
}

#[derive(Debug)]
pub(crate) enum AllowlistSyncRefusal {
    StateLock(String),
    InvalidState(String),
    FileTooLarge(u64),
    StateIo(String),
    /// The DNS policy or the `allowlist` key cannot be applied as written.
    Malformed(String),
    /// Opening, verifying, reading or writing the LMDB env failed, including
    /// `Containment`.
    Lmdb(BlocklistError),
}

impl std::fmt::Display for AllowlistSyncRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StateLock(reason) => write!(f, "state lock failed: {reason}"),
            Self::InvalidState(reason) => write!(f, "invalid state.json: {reason}"),
            Self::FileTooLarge(bytes) => write!(f, "state.json is too large ({bytes} bytes)"),
            Self::StateIo(reason) => write!(f, "unreadable state.json: {reason}"),
            Self::Malformed(reason) => write!(f, "malformed state.json: {reason}"),
            Self::Lmdb(error) => write!(f, "allowlist LMDB: {error}"),
        }
    }
}

/// Makes the allowlist LMDB hold exactly the enabled entries of `state_path`,
/// read under `state.json.lock` (reentrant).
///
/// A missing `state.json` empties the allowlist. A file that is invalid,
/// larger than 16 MiB, unreadable or of another schema, malformed DNS policy
/// or a malformed `allowlist`, and any domain the resolver cannot store, are
/// refused before LMDB is opened. The current contents are listed first, for
/// the diff the log reports, and the set is published even when unchanged:
/// the boot sync rewrites LMDB from `state.json` every time (F1D-03). Logs the
/// outcome once.
pub(crate) fn sync_allowlist_from_state(state_path: &Path) -> AllowlistSyncOutcome {
    let outcome = sync_allowlist(state_path);
    match &outcome {
        AllowlistSyncOutcome::Synced { added, removed }
            if !added.is_empty() || !removed.is_empty() =>
        {
            log::info!(
                "allowlist synced from state.json: added {}, removed {}",
                added.len(),
                removed.len()
            );
            log::debug!("allowlist sync added {added:?}, removed {removed:?}");
        }
        AllowlistSyncOutcome::Synced { .. } => {}
        AllowlistSyncOutcome::Refused(refusal) => {
            log::error!("allowlist sync refused, LMDB left as it was: {refusal}");
        }
    }
    outcome
}

fn sync_allowlist(state_path: &Path) -> AllowlistSyncOutcome {
    use macdns_config::normalization::{self, Allowlist};
    use macdns_config::state_file::{self, StateRead};
    let refuse = AllowlistSyncOutcome::Refused;

    let _state_lock = match macdns_config::file_lock::acquire(state_path) {
        Ok(guard) => guard,
        Err(error) => return refuse(AllowlistSyncRefusal::StateLock(error.to_string())),
    };
    let entries = match state_file::read(state_path) {
        StateRead::Missing => Vec::new(),
        StateRead::Valid(document) => {
            let normalized = match normalization::normalize_full_config(&document, None) {
                Ok(normalized) => normalized,
                Err(rejection) => return refuse(AllowlistSyncRefusal::Malformed(rejection.0)),
            };
            match normalization::allowlist(&normalized) {
                Allowlist::Valid(entries) => entries,
                Allowlist::Missing | Allowlist::Invalid => {
                    return refuse(AllowlistSyncRefusal::Malformed(
                        "allowlist is not a list of valid entries".to_owned(),
                    ))
                }
            }
        }
        StateRead::Invalid(reason) => return refuse(AllowlistSyncRefusal::InvalidState(reason)),
        StateRead::TooLarge(bytes) => return refuse(AllowlistSyncRefusal::FileTooLarge(bytes)),
        StateRead::Io(reason) => return refuse(AllowlistSyncRefusal::StateIo(reason)),
    };

    let mut wanted = BTreeSet::new();
    for entry in entries.iter().filter(|entry| entry.enabled) {
        match DomainName::new(&entry.domain) {
            Ok(name) => {
                wanted.insert(name.as_original().to_owned());
            }
            Err(error) => return refuse(AllowlistSyncRefusal::Lmdb(error)),
        }
    }

    let _init = allowlist_init_lock()
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let db = match verified_allowlist_for_write() {
        Ok(db) => db,
        Err(error) => return refuse(AllowlistSyncRefusal::Lmdb(error)),
    };
    let current: BTreeSet<String> = match db.list_domains() {
        Ok(listed) => listed.into_iter().collect(),
        Err(error) => return refuse(AllowlistSyncRefusal::Lmdb(error)),
    };
    let added: Vec<String> = wanted.difference(&current).cloned().collect();
    let removed: Vec<String> = current.difference(&wanted).cloned().collect();
    let names: Vec<DomainName> = wanted
        .iter()
        .filter_map(|domain| DomainName::new(domain).ok())
        .collect();
    if let Err(error) = db.replace_domains(&names) {
        return refuse(AllowlistSyncRefusal::Lmdb(error));
    }
    AllowlistSyncOutcome::Synced { added, removed }
}

/// Query-path allowlist accessor. An allowlist that cannot be opened is
/// treated as empty and only retried after the backoff window, so a broken
/// database costs one `mdb_env_open` per window instead of one per query and
/// never fails the DNS answer.
fn allowlist_for_query() -> Option<Arc<AllowlistDb>> {
    if let Some(existing) = allowlist_slot().load().as_ref().clone() {
        return Some(existing.db.clone());
    }
    if allowlist_backoff_active() {
        return None;
    }
    match get_or_open_allowlist() {
        Ok(db) => db,
        Err(e) => {
            note_filtering_degraded("allowlist", &e);
            None
        }
    }
}

/// Single funnel for `mdb_env_open` on the allowlist, so the backoff logic
/// and the tests share one accounting point. The parent of `path`
/// (`blocklists/`) is the trusted root: it is created when missing, and it
/// and the env are opened without following symlinks.
fn open_allowlist_env(path: &Path) -> crate::lmdb::Result<CachedAllowlist> {
    #[cfg(test)]
    ALLOWLIST_OPEN_ATTEMPTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let (Some(parent), Some(Component::Normal(env_name))) =
        (path.parent(), path.components().next_back())
    else {
        return Err(BlocklistError::Containment(format!(
            "allowlist path {} must end in a plain name",
            path.display()
        )));
    };
    let root = open_trusted_blocklists_root(parent, true)?;
    let (db, identity) = AllowlistDb::open_verified(&root, env_name)?;
    Ok(CachedAllowlist {
        db: Arc::new(db),
        root,
        env_name: env_name.to_os_string(),
        identity,
    })
}

#[cfg(test)]
static ALLOWLIST_OPEN_ATTEMPTS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
pub(crate) fn take_allowlist_open_attempts() -> usize {
    ALLOWLIST_OPEN_ATTEMPTS.swap(0, std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ReloadOutcome {
    Applied,
    /// Selected categories whose database has not been downloaded yet. The
    /// previous snapshot stays live, but the settings themselves are valid and
    /// a refresh will publish the databases, so the host must keep them.
    PendingMissing {
        missing: usize,
    },
    /// A selected database exists but is corrupt or unopenable. This is a
    /// hard failure the host must surface.
    KeptPrevious {
        open_failed: usize,
    },
}

impl ReloadOutcome {
    /// Whether the host may keep the persisted settings.
    pub fn accepted(self) -> bool {
        matches!(self, Self::Applied | Self::PendingMissing { .. })
    }
}

/// Called by the scheduler on configure and refresh, and by the reload FFI.
/// Each caller logs the outcome, because only the caller knows what follows.
/// `blocklists_dir` is the trusted root: every selected env must lie under
/// it, and every directory in between is opened without following symlinks.
/// An env outside it, or behind a symlink, counts as a database that failed
/// to open.
pub(crate) fn reload_from_config_in(
    cfg: &BlocklistConfig,
    blocklists_dir: &Path,
    source: &str,
) -> ReloadOutcome {
    let slot = BLOCKLIST.get_or_init(|| ArcSwap::from_pointee(MultiCategoryDb::new()));
    let had_live_snapshot = slot.load().database_count() > 0;
    let stale_dropped = drop_stale_cached_dbs(cfg, blocklists_dir, source);
    if stale_dropped > 0 {
        std::thread::yield_now();
    }

    let mut result = build_db_from_config_with_stats(cfg, blocklists_dir, source);
    if stale_dropped > 0 && result.open_failed > 0 {
        for delay_ms in [10, 50, 100] {
            std::thread::sleep(Duration::from_millis(delay_ms));
            result = build_db_from_config_with_stats(cfg, blocklists_dir, source);
            if result.open_failed == 0 {
                break;
            }
        }
    }

    if result.open_failed > 0 && had_live_snapshot {
        drop(result.db);
        prune_unused_cached_dbs();
        return ReloadOutcome::KeptPrevious {
            open_failed: result.open_failed,
        };
    }

    if result.missing > 0 && had_live_snapshot {
        drop(result.db);
        prune_unused_cached_dbs();
        return ReloadOutcome::PendingMissing {
            missing: result.missing,
        };
    }

    slot.store(Arc::new(result.db));
    prune_unused_cached_dbs();
    ReloadOutcome::Applied
}

/// Whether the live snapshot filters with every database `cfg` selects.
/// `ReloadOutcome::Applied` does not say that: a load with nothing live before
/// it publishes whatever opened and skips the rest.
pub fn live_snapshot_covers(cfg: &BlocklistConfig) -> bool {
    let live = BLOCKLIST.get().map(|slot| slot.load_full());
    cfg.blocklists.iter().all(|entry| {
        live.as_ref()
            .is_some_and(|db| db.holds_database(&entry.db_path))
    })
}

fn prune_unused_cached_dbs() {
    db_cache()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .retain(|_, cached| Arc::strong_count(&cached.db) > 1);
}

/// Drops the cached handles whose env no longer has the identity they were
/// opened at, so the build after it reopens them.
fn drop_stale_cached_dbs(cfg: &BlocklistConfig, blocklists_dir: &Path, source: &str) -> usize {
    if !cfg.enabled {
        return 0;
    }

    let mut cache = db_cache().lock().unwrap_or_else(|p| p.into_inner());
    let stale_paths: Vec<PathBuf> = cfg
        .blocklists
        .iter()
        .filter_map(|entry| {
            let cached = cache.get(&entry.db_path)?;
            let (chain, env_name) = env_location(blocklists_dir, &entry.db_path).ok()?;
            let live = VerifiedEnvIdentity::capture(&chain, &env_name).ok()?;
            (cached.identity != live).then(|| entry.db_path.clone())
        })
        .collect();

    for path in &stale_paths {
        log::info!(
            "blocklist {}: db_path {} changed on disk, dropping cached env before reload",
            source,
            path.display(),
        );
        cache.remove(path);
    }

    stale_paths.len()
}

struct BuildDbResult {
    db: MultiCategoryDb,
    /// Databases present on disk that could not be opened (corrupt).
    open_failed: usize,
    /// Databases the config selects that are not downloaded yet.
    missing: usize,
}

fn build_db_from_config_with_stats(
    cfg: &BlocklistConfig,
    blocklists_dir: &Path,
    source: &str,
) -> BuildDbResult {
    if !cfg.enabled {
        log::info!("blocklist {}: disabled (cfg.enabled=false)", source);
        // Publication decides which cached handles are still needed.
        return BuildDbResult {
            db: MultiCategoryDb::new(),
            open_failed: 0,
            missing: 0,
        };
    }
    let mut dbs = Vec::new();
    let mut skipped_missing = 0usize;
    let mut skipped_open = 0usize;
    let mut reused = 0usize;
    let mut opened = 0usize;

    // Track paths seen in this config so we can drop the rest from the cache.
    let mut active_paths: std::collections::HashSet<PathBuf> =
        std::collections::HashSet::with_capacity(cfg.blocklists.len());

    // Poison recovery. A panic in a previous holder might leave a partially
    // inserted entry but cannot corrupt the LMDB env handles themselves, so
    // reclaiming the guard is safer than aborting the agent on the next
    // reload.
    let mut cache = db_cache().lock().unwrap_or_else(|p| p.into_inner());
    for entry in &cfg.blocklists {
        let opened_env = env_location(blocklists_dir, &entry.db_path)
            .and_then(|(chain, name)| open_or_reuse_in(&mut cache, &chain, &name));
        match opened_env {
            Ok((db, was_reused)) => {
                active_paths.insert(entry.db_path.clone());
                dbs.push((db, entry.clone()));
                if was_reused {
                    reused += 1;
                } else {
                    opened += 1;
                }
            }
            Err(error) if is_not_found(&error) => {
                skipped_missing += 1;
                log::warn!(
                    "blocklist {}: skip {} — db_path or its data.mdb is missing: {}",
                    source,
                    entry.tag,
                    entry.db_path.display()
                );
            }
            Err(error) => {
                active_paths.insert(entry.db_path.clone());
                skipped_open += 1;
                log::warn!(
                    "blocklist {}: skip {} — open failed: {}",
                    source,
                    entry.tag,
                    error
                );
            }
        }
    }

    // Published and in-flight snapshots must retain reusable LMDB handles
    // until the reload has decided whether to publish the candidate.
    let removed: Vec<PathBuf> = cache
        .keys()
        .filter(|p| !active_paths.contains(*p) && Arc::strong_count(&cache[*p].db) == 1)
        .cloned()
        .collect();
    for p in &removed {
        cache.remove(p);
    }
    drop(cache);

    log::info!(
        "blocklist {}: loaded={} requested={} missing={} open_failed={} reused={} opened={} dropped={}",
        source,
        dbs.len(),
        cfg.blocklists.len(),
        skipped_missing,
        skipped_open,
        reused,
        opened,
        removed.len(),
    );
    BuildDbResult {
        db: MultiCategoryDb::from_databases(dbs),
        open_failed: skipped_open,
        missing: skipped_missing,
    }
}

/// Receives one sampled BLOCKED line. Strings are valid only for the call
/// duration, so host code must copy them before returning, and the callback
/// must not unwind across FFI. `suppressed_before` is the number of lines the
/// log budget withheld since the previous delivered line. The host reports a
/// non-zero count before logging this line.
pub type BlockedSampledCallback = extern "C" fn(
    domain: *const std::os::raw::c_char,
    rule: *const std::os::raw::c_char,
    category: *const std::os::raw::c_char,
    suppressed_before: u64,
);

static CALLBACK: OnceLock<ArcSwap<Option<BlockedSampledCallback>>> = OnceLock::new();

fn callback_slot() -> &'static ArcSwap<Option<BlockedSampledCallback>> {
    CALLBACK.get_or_init(|| ArcSwap::from_pointee(None))
}

/// `None` clears the slot, which stops both the hand-off in `decide()` and the
/// sampling: observations nobody can log are not counted against the budget.
pub fn set_blocked_sampled_callback(cb: Option<BlockedSampledCallback>) {
    callback_slot().store(Arc::new(cb));
}

/// Lines per window the BLOCKED log may write before it starts suppressing.
const BLOCKED_LOG_LIMIT_PER_WINDOW: u32 = 50;
/// Window length on the monotonic clock, in milliseconds.
const BLOCKED_LOG_WINDOW_MS: u64 = 1_000;

/// Emission budget for the per-block INFO line.
///
/// Normal blocked traffic stays fully logged. A flood is capped per window and
/// the loss is carried to the first line of the next window, so the log cannot
/// become the amplifier it was when every blocked query wrote a line. Only the
/// log is sampled: stats and the lookup history count every blocked lookup on
/// the query path, before any of this runs.
#[derive(Debug)]
pub(crate) struct BlockedLogSampler {
    limit_per_window: u32,
    window_ms: u64,
    window_start_ms: Option<u64>,
    emitted: u32,
    suppressed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SampleOutcome {
    /// Whether this observation's own BLOCKED line is delivered.
    pub(crate) emit: bool,
    /// Lines suppressed since the previous delivered line. Non-zero only on
    /// the first line of a window that follows suppression.
    pub(crate) suppressed_before: u64,
}

impl BlockedLogSampler {
    pub(crate) fn new(limit_per_window: u32, window_ms: u64) -> Self {
        Self {
            limit_per_window,
            window_ms,
            window_start_ms: None,
            emitted: 0,
            suppressed: 0,
        }
    }

    pub(crate) fn admit(&mut self, now_ms: u64) -> SampleOutcome {
        let in_window = self
            .window_start_ms
            .is_some_and(|start| now_ms.saturating_sub(start) < self.window_ms);
        if !in_window {
            let carried = self.suppressed;
            self.window_start_ms = Some(now_ms);
            self.emitted = 1;
            self.suppressed = 0;
            return SampleOutcome {
                emit: true,
                suppressed_before: carried,
            };
        }
        if self.emitted < self.limit_per_window {
            self.emitted += 1;
            return SampleOutcome {
                emit: true,
                suppressed_before: 0,
            };
        }
        self.suppressed += 1;
        SampleOutcome {
            emit: false,
            suppressed_before: 0,
        }
    }
}

/// Milliseconds on the monotonic clock since the first telemetry reading.
fn monotonic_ms() -> u64 {
    static ANCHOR: OnceLock<Instant> = OnceLock::new();
    let elapsed = ANCHOR.get_or_init(Instant::now).elapsed();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

struct BlockedEvent {
    domain: String,
    rule: String,
    category: String,
}

/// The blocklist matches by parent, so unique blocked names are trivial to
/// generate. Telemetry therefore has to be bounded: `decide()` only hands the
/// observation over, and every `CString`, the FFI call, and whatever the host
/// does with it happen on the consumer thread instead of the query path.
const BLOCKED_QUEUE_CAPACITY: usize = 1024;

static BLOCKED_QUEUE: OnceLock<SyncSender<BlockedEvent>> = OnceLock::new();
/// Observations discarded because the queue was full. Losing telemetry under
/// saturation is the deliberate trade; losing it silently is not.
static BLOCKED_DROPPED: AtomicU64 = AtomicU64::new(0);
static BLOCKED_DROP_LOG_ANCHOR: Mutex<Option<Instant>> = Mutex::new(None);
const BLOCKED_DROP_LOG_INTERVAL: Duration = Duration::from_secs(60);

/// Observations dropped by a full telemetry queue since process start.
#[cfg(test)]
fn blocked_events_dropped() -> u64 {
    BLOCKED_DROPPED.load(Ordering::Relaxed)
}

/// Lazily creates the bounded queue and its single long-lived consumer. A
/// consumer that cannot be started leaves the receiver dropped, which turns
/// every send into a counted drop instead of a stall.
fn blocked_queue() -> &'static SyncSender<BlockedEvent> {
    BLOCKED_QUEUE.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel(BLOCKED_QUEUE_CAPACITY);
        if let Err(e) = std::thread::Builder::new()
            .name("macdns-blocked-telemetry".to_owned())
            .spawn(move || consume_blocked_events(&rx))
        {
            log::error!(
                "blocked telemetry consumer failed to start: {}; observations will be dropped",
                e
            );
        }
        tx
    })
}

/// Query-path hand-off. Never blocks: back-pressuring DNS resolution on
/// telemetry would be the worse failure.
fn publish_blocked_event(domain: &str, rule: &str, category: &str) {
    let event = BlockedEvent {
        domain: domain.to_owned(),
        rule: rule.to_owned(),
        category: category.to_owned(),
    };
    try_publish_blocked(blocked_queue(), event);
}

fn try_publish_blocked(tx: &SyncSender<BlockedEvent>, event: BlockedEvent) -> bool {
    if tx.try_send(event).is_ok() {
        return true;
    }
    let total = BLOCKED_DROPPED.fetch_add(1, Ordering::Relaxed) + 1;
    let mut anchor = BLOCKED_DROP_LOG_ANCHOR
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    if anchor.is_none_or(|at| at.elapsed() >= BLOCKED_DROP_LOG_INTERVAL) {
        *anchor = Some(Instant::now());
        drop(anchor);
        log::warn!(
            "blocked telemetry saturated: {} observation(s) dropped since start",
            total
        );
    }
    false
}

/// The single consumer. Runs for the process lifetime, like the callback slot
/// it reads, and owns the only production sampler, so a resolver stop and
/// start neither resets the window nor loses the carried suppression count.
fn consume_blocked_events(rx: &Receiver<BlockedEvent>) {
    let mut sampler = BlockedLogSampler::new(BLOCKED_LOG_LIMIT_PER_WINDOW, BLOCKED_LOG_WINDOW_MS);
    let mut deliver = |event: &BlockedEvent| deliver_sampled(&mut sampler, monotonic_ms(), event);
    while drain_blocked_batch(rx, &mut deliver) {}
}

/// Delivers `event` if a callback is registered and the budget admits it. The
/// callback check comes first, so an observation nobody can log is not
/// counted, and a suppressed observation never allocates a `CString`.
fn deliver_sampled(sampler: &mut BlockedLogSampler, now_ms: u64, event: &BlockedEvent) {
    let cb_guard = callback_slot().load();
    let Some(cb) = **cb_guard else {
        return;
    };
    let outcome = sampler.admit(now_ms);
    if outcome.emit {
        invoke_blocked_callback(cb, event, outcome.suppressed_before);
    }
}

/// Waits for one observation, then delivers everything already queued behind
/// it, so a burst costs one wake-up instead of one per observation. Returns
/// `false` once every sender is gone.
fn drain_blocked_batch(
    rx: &Receiver<BlockedEvent>,
    deliver: &mut impl FnMut(&BlockedEvent),
) -> bool {
    let Ok(first) = rx.recv() else {
        return false;
    };
    deliver(&first);
    while let Ok(event) = rx.try_recv() {
        deliver(&event);
    }
    true
}

fn invoke_blocked_callback(
    cb: BlockedSampledCallback,
    event: &BlockedEvent,
    suppressed_before: u64,
) {
    if let (Ok(domain), Ok(rule), Ok(category)) = (
        std::ffi::CString::new(event.domain.as_str()),
        std::ffi::CString::new(event.rule.as_str()),
        std::ffi::CString::new(event.category.as_str()),
    ) {
        cb(
            domain.as_ptr(),
            rule.as_ptr(),
            category.as_ptr(),
            suppressed_before,
        );
    }
}

/// Hands one BLOCKED line straight to the registered callback, past the queue
/// and the log budget, so the host's handling of every field, including
/// `suppressed_before`, is testable without a flood.
#[cfg(feature = "test-hooks")]
pub(crate) fn emit_blocked_to_callback(
    domain: &str,
    rule: &str,
    category: &str,
    suppressed_before: u64,
) {
    let cb_guard = callback_slot().load();
    if let Some(cb) = **cb_guard {
        let event = BlockedEvent {
            domain: domain.to_owned(),
            rule: rule.to_owned(),
            category: category.to_owned(),
        };
        invoke_blocked_callback(cb, &event, suppressed_before);
    }
}

/// Sampler driven by `dns_test_blocked_sampler_configure` and
/// `dns_test_blocked_emit_at` under a manual clock. It runs the same
/// `deliver_sampled` as the consumer, synchronously on the caller's thread,
/// and never touches the production sampler.
#[cfg(test)]
static TEST_SAMPLER: Mutex<Option<BlockedLogSampler>> = Mutex::new(None);

/// Replaces the test sampler with a fresh one. Zero limits are rejected.
#[cfg(test)]
pub(crate) fn test_sampler_configure(limit_per_window: u32, window_ms: u64) -> bool {
    if limit_per_window == 0 || window_ms == 0 {
        return false;
    }
    *TEST_SAMPLER.lock().unwrap_or_else(|p| p.into_inner()) =
        Some(BlockedLogSampler::new(limit_per_window, window_ms));
    true
}

/// One observation at `now_ms` through the test sampler and the registered
/// callback. `false` when no test sampler is configured.
#[cfg(test)]
pub(crate) fn test_sampler_emit_at(now_ms: u64, domain: &str, rule: &str, category: &str) -> bool {
    let mut guard = TEST_SAMPLER.lock().unwrap_or_else(|p| p.into_inner());
    let Some(sampler) = guard.as_mut() else {
        return false;
    };
    let event = BlockedEvent {
        domain: domain.to_owned(),
        rule: rule.to_owned(),
        category: category.to_owned(),
    };
    deliver_sampled(sampler, now_ms, &event);
    true
}

/// Filtering decision for one query. Infallible by design: an unusable
/// allowlist or blocklist database degrades filtering (`note_filtering_degraded`)
/// and the query keeps flowing, because a filtering database is user policy,
/// not an authorization boundary. Licensing and proxy-control are the opposite
/// (they fail closed) and must not be modelled on this.
pub fn decide(domain: &str, qtype: RecordType) -> BlockDecision {
    decide_with_match(domain, qtype).0
}

/// `decide`, plus the blocklist entry that matched. The match is `Some`
/// exactly when the decision blocks.
pub fn decide_with_match(domain: &str, qtype: RecordType) -> (BlockDecision, Option<BlockMatch>) {
    let Ok(name) = DomainName::new(domain) else {
        return (BlockDecision::Allow, None);
    };

    if let Some(list) = allowlist_for_query() {
        match list.check_with_parents(&name) {
            Ok(Some(_)) => return (BlockDecision::Allow, None),
            Ok(None) => {}
            Err(e) => note_filtering_degraded("allowlist lookup", &e.to_string()),
        }
    }

    let block_match = BLOCKLIST.get().and_then(|s| s.load().check_domain(&name));

    let Some(m) = block_match else {
        return (BlockDecision::Allow, None);
    };

    if callback_slot().load().is_some() {
        publish_blocked_event(domain, m.matched_rule.as_str(), m.tag.as_str());
    }

    (decision_for_action(m.action, qtype), Some(m))
}

fn decision_for_action(action: BlockAction, qtype: RecordType) -> BlockDecision {
    match action {
        BlockAction::Null => match qtype {
            RecordType::A => BlockDecision::AddressA(Ipv4Addr::UNSPECIFIED),
            RecordType::AAAA => BlockDecision::AddressAAAA(Ipv6Addr::UNSPECIFIED),
            _ => BlockDecision::Nodata,
        },
        BlockAction::Nxdomain => BlockDecision::Nxdomain,
        BlockAction::Localhost => match qtype {
            RecordType::A => BlockDecision::AddressA(Ipv4Addr::LOCALHOST),
            RecordType::AAAA => BlockDecision::AddressAAAA(Ipv6Addr::LOCALHOST),
            _ => BlockDecision::Nodata,
        },
        BlockAction::CustomIp(ip) => match (ip, qtype) {
            (std::net::IpAddr::V4(v4), RecordType::A) => BlockDecision::AddressA(v4),
            (std::net::IpAddr::V6(v6), RecordType::AAAA) => BlockDecision::AddressAAAA(v6),
            _ => BlockDecision::Nodata,
        },
    }
}

/// Serializes tests that touch the process-wide `BLOCKLIST` / `ALLOWLIST`
/// slots and the LMDB env cache. Shared with the scheduler tests, which drive
/// `reload_from_config` through `configure`.
#[cfg(test)]
pub(crate) fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    TEST_LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Publishes an arbitrary snapshot so tests can install fault-injected
/// categories that no on-disk config could produce.
#[cfg(test)]
pub(crate) fn install_snapshot_for_tests(db: MultiCategoryDb) {
    BLOCKLIST
        .get_or_init(|| ArcSwap::from_pointee(MultiCategoryDb::new()))
        .store(Arc::new(db));
}

#[cfg(test)]
pub(crate) fn live_database_count() -> usize {
    BLOCKLIST
        .get()
        .map(|slot| slot.load().database_count())
        .unwrap_or(0)
}

/// Drops the published snapshot and the cached LMDB envs for `paths`, so the
/// next test can reopen the same directories.
#[cfg(test)]
pub(crate) fn reset_for_tests(paths: &[&Path]) {
    if let Some(slot) = BLOCKLIST.get() {
        slot.store(Arc::new(MultiCategoryDb::new()));
    }
    let mut cache = db_cache().lock().unwrap_or_else(|p| p.into_inner());
    for path in paths {
        cache.remove(*path);
    }
}

#[cfg(test)]
mod tests {
    use super::test_lock as lock;
    use super::*;
    use hickory_proto::rr::RecordType;

    /// The directory holding every env `cfg` selects, the trusted root of
    /// these tests.
    fn shared_parent(cfg: &BlocklistConfig) -> PathBuf {
        let parents: std::collections::HashSet<&Path> = cfg
            .blocklists
            .iter()
            .map(|entry| entry.db_path.parent().unwrap())
            .collect();
        assert_eq!(parents.len(), 1, "the selected envs share one directory");
        parents.into_iter().next().unwrap().to_path_buf()
    }

    fn reload_from_config(cfg: &BlocklistConfig, source: &str) -> ReloadOutcome {
        reload_from_config_in(cfg, &shared_parent(cfg), source)
    }

    fn build_db_from_config(cfg: &BlocklistConfig, source: &str) -> MultiCategoryDb {
        build_db_from_config_with_stats(cfg, &shared_parent(cfg), source).db
    }

    #[test]
    fn decision_without_init_is_allow() {
        let _guard = lock();
        assert!(matches!(
            decide("ads.example.com", RecordType::A),
            BlockDecision::Allow
        ));
    }

    #[test]
    fn decision_for_action_honors_configured_policy() {
        assert!(matches!(
            decision_for_action(BlockAction::Nxdomain, RecordType::A),
            BlockDecision::Nxdomain
        ));
        assert!(matches!(
            decision_for_action(BlockAction::Localhost, RecordType::A),
            BlockDecision::AddressA(ip) if ip == std::net::Ipv4Addr::LOCALHOST
        ));
        assert!(matches!(
            decision_for_action(BlockAction::Localhost, RecordType::MX),
            BlockDecision::Nodata
        ));
    }

    fn blocked_event(domain: &str) -> BlockedEvent {
        BlockedEvent {
            domain: domain.to_owned(),
            rule: "doubleclick.net".to_owned(),
            category: "ads_tracking".to_owned(),
        }
    }

    /// A flood of blocked queries must cost a bounded queue, not an unbounded
    /// backlog, and every observation the queue refuses must be counted.
    #[test]
    fn blocked_queue_saturation_counts_every_drop() {
        let _guard = lock();
        let (tx, rx) = std::sync::mpsc::sync_channel(2);
        let before = blocked_events_dropped();

        let mut accepted = 0;
        for i in 0..5 {
            if try_publish_blocked(&tx, blocked_event(&format!("x{i}.doubleclick.net"))) {
                accepted += 1;
            }
        }

        assert_eq!(accepted, 2, "the queue must stop at capacity");
        assert_eq!(
            blocked_events_dropped() - before,
            3,
            "every discarded observation must be counted"
        );
        drop(rx);
    }

    /// One wake-up must drain everything queued behind it, and a closed queue
    /// must end the consumer instead of spinning.
    #[test]
    fn blocked_batch_drain_delivers_every_queued_event() {
        let (tx, rx) = std::sync::mpsc::sync_channel(8);
        for i in 0..4 {
            let sent = tx.try_send(blocked_event(&format!("x{i}.doubleclick.net")));
            assert!(sent.is_ok(), "the batch must fit before the drain runs");
        }

        let mut delivered: Vec<String> = Vec::new();
        {
            let mut collect = |event: &BlockedEvent| delivered.push(event.domain.clone());
            assert!(drain_blocked_batch(&rx, &mut collect));
            drop(tx);
            assert!(
                !drain_blocked_batch(&rx, &mut collect),
                "a closed queue must end the consumer"
            );
        }

        assert_eq!(
            delivered.len(),
            4,
            "one wake-up must drain the whole batch, without losing an observation"
        );
    }

    /// What the sampled callback delivered, in order. Shared by every test that
    /// registers `record_delivery`, each filtering on its own domains, because
    /// the long-lived consumer may still deliver another test's observations.
    static DELIVERED: Mutex<Vec<(String, String, String, u64)>> = Mutex::new(Vec::new());

    extern "C" fn record_delivery(
        domain: *const std::os::raw::c_char,
        rule: *const std::os::raw::c_char,
        category: *const std::os::raw::c_char,
        suppressed_before: u64,
    ) {
        let read = |p: *const std::os::raw::c_char| {
            // SAFETY: the resolver passes valid NUL-terminated strings for the
            // call duration.
            unsafe { std::ffi::CStr::from_ptr(p) }
                .to_string_lossy()
                .into_owned()
        };
        DELIVERED.lock().unwrap_or_else(|p| p.into_inner()).push((
            read(domain),
            read(rule),
            read(category),
            suppressed_before,
        ));
    }

    /// Deliveries for domains ending in `suffix`, without the rule and
    /// category, which the caller checks separately when it cares.
    fn delivered_for(suffix: &str) -> Vec<(String, u64)> {
        DELIVERED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(domain, ..)| domain.ends_with(suffix))
            .map(|(domain, _, _, suppressed)| (domain.clone(), *suppressed))
            .collect()
    }

    /// Registers `record_delivery` and clears it on drop, so no other test
    /// inherits a callback that counts against the budget.
    struct RecordingCallback;

    impl RecordingCallback {
        fn install() -> Self {
            set_blocked_sampled_callback(Some(record_delivery));
            RecordingCallback
        }
    }

    impl Drop for RecordingCallback {
        fn drop(&mut self) {
            set_blocked_sampled_callback(None);
        }
    }

    fn event(domain: &str, rule: &str, category: &str) -> BlockedEvent {
        BlockedEvent {
            domain: domain.to_owned(),
            rule: rule.to_owned(),
            category: category.to_owned(),
        }
    }

    fn outcome(emit: bool, suppressed_before: u64) -> SampleOutcome {
        SampleOutcome {
            emit,
            suppressed_before,
        }
    }

    /// 1:1 port of `BlockedQueryLogTests.testLogSamplerCapsAWindowAndReportsSuppression`.
    #[test]
    fn log_sampler_caps_a_window_and_reports_suppression() {
        let mut sampler = BlockedLogSampler::new(3, 1_000);

        assert_eq!(sampler.admit(10_000), outcome(true, 0));
        assert_eq!(sampler.admit(10_100), outcome(true, 0));
        assert_eq!(sampler.admit(10_200), outcome(true, 0));
        assert_eq!(sampler.admit(10_300), outcome(false, 0));
        assert_eq!(sampler.admit(10_400), outcome(false, 0));
        assert_eq!(
            sampler.admit(11_500),
            outcome(true, 2),
            "a new window must report what the budget suppressed"
        );
        assert_eq!(sampler.admit(11_600), outcome(true, 0));
    }

    /// 1:1 port of
    /// `BlockedQueryLogTests.testBlockedLinesFollowTheBudgetAndReportWhatWasSuppressed`:
    /// the suppressed count reaches the host with the first line of the next
    /// window, which the host logs before that line.
    #[test]
    fn blocked_lines_follow_the_budget_and_report_what_was_suppressed() {
        let _guard = lock();
        let _cb = RecordingCallback::install();
        let mut sampler = BlockedLogSampler::new(2, 1_000);

        let suffix = ".budget-port.example";
        let a = format!("a{suffix}");
        let b = format!("b{suffix}");
        let c = format!("c{suffix}");
        let d = format!("d{suffix}");
        deliver_sampled(&mut sampler, 10_000, &event(&a, "example", "ads_tracking"));
        deliver_sampled(&mut sampler, 10_000, &event(&b, "example", "ads_tracking"));
        deliver_sampled(&mut sampler, 10_000, &event(&c, "example", "ads_tracking"));
        deliver_sampled(
            &mut sampler,
            11_500,
            &event(&d, "d.example", "malware_security"),
        );

        assert_eq!(
            delivered_for(suffix),
            vec![(a, 0), (b, 0), (d.clone(), 1)],
            "c is suppressed and reported once, with d"
        );
        let last = DELIVERED
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(domain, ..)| *domain == d)
            .cloned()
            .unwrap();
        assert_eq!(
            (last.1.as_str(), last.2.as_str()),
            ("d.example", "malware_security"),
            "rule and category reach the host unchanged"
        );
    }

    /// Two deterministic windows at the production budget: line 50 of a
    /// window is delivered, line 51 is not, and the next window's first line
    /// carries exactly the suppressed count.
    #[test]
    fn production_budget_delivers_fifty_per_window_and_carries_the_rest() {
        let _guard = lock();
        let _cb = RecordingCallback::install();
        let mut sampler =
            BlockedLogSampler::new(BLOCKED_LOG_LIMIT_PER_WINDOW, BLOCKED_LOG_WINDOW_MS);
        let suffix = ".two-windows.example";

        for i in 0..60 {
            deliver_sampled(
                &mut sampler,
                5_000 + i,
                &event(&format!("w1-{i}{suffix}"), "example", "ads_tracking"),
            );
        }
        let first = delivered_for(suffix);
        assert_eq!(first.len(), 50, "the window delivers exactly its budget");
        assert_eq!(
            first.last().unwrap().0,
            format!("w1-49{suffix}"),
            "line 50 is delivered"
        );
        assert!(
            !first
                .iter()
                .any(|(domain, _)| *domain == format!("w1-50{suffix}")),
            "line 51 is suppressed"
        );
        assert!(first.iter().all(|(_, suppressed)| *suppressed == 0));

        // 5_999 is still inside the first window; 6_000 opens the second.
        deliver_sampled(
            &mut sampler,
            5_999,
            &event(&format!("late{suffix}"), "example", "ads_tracking"),
        );
        deliver_sampled(
            &mut sampler,
            6_000,
            &event(&format!("w2-0{suffix}"), "example", "ads_tracking"),
        );
        deliver_sampled(
            &mut sampler,
            6_001,
            &event(&format!("w2-1{suffix}"), "example", "ads_tracking"),
        );

        let second: Vec<_> = delivered_for(suffix).into_iter().skip(50).collect();
        assert_eq!(
            second,
            vec![(format!("w2-0{suffix}"), 11), (format!("w2-1{suffix}"), 0)],
            "10 suppressed in the flood plus the late line, reported once"
        );
    }

    /// With no callback registered nothing is delivered and nothing counts
    /// against the budget, so a later registration starts with a clean window.
    #[test]
    fn absent_callback_neither_delivers_nor_counts() {
        let _guard = lock();
        set_blocked_sampled_callback(None);
        let mut sampler = BlockedLogSampler::new(2, 1_000);
        let suffix = ".absent-callback.example";

        for i in 0..5 {
            deliver_sampled(
                &mut sampler,
                1_000,
                &event(&format!("x{i}{suffix}"), "example", "ads_tracking"),
            );
        }
        assert!(delivered_for(suffix).is_empty());
        assert!(
            sampler.window_start_ms.is_none() && sampler.suppressed == 0,
            "an observation nobody can log must not open a window or count"
        );

        let _cb = RecordingCallback::install();
        deliver_sampled(
            &mut sampler,
            1_000,
            &event(&format!("y0{suffix}"), "example", "ads_tracking"),
        );
        deliver_sampled(
            &mut sampler,
            1_000,
            &event(&format!("y1{suffix}"), "example", "ads_tracking"),
        );
        assert_eq!(
            delivered_for(suffix),
            vec![(format!("y0{suffix}"), 0), (format!("y1{suffix}"), 0)]
        );
    }

    /// The host registers the callback again while the process lives
    /// (`ResolverModule.ensureCallbacksRegistered`). That is not a new
    /// process, so the window and the carried suppression count must survive
    /// it.
    #[test]
    fn re_registering_the_callback_keeps_the_window_and_the_carried_count() {
        let _guard = lock();
        let _cb = RecordingCallback::install();
        let mut sampler = BlockedLogSampler::new(2, 1_000);
        let suffix = ".restart.example";

        for i in 0..4 {
            deliver_sampled(
                &mut sampler,
                20_000,
                &event(&format!("r{i}{suffix}"), "example", "ads_tracking"),
            );
        }
        set_blocked_sampled_callback(None);
        set_blocked_sampled_callback(Some(record_delivery));
        deliver_sampled(
            &mut sampler,
            20_500,
            &event(&format!("same-window{suffix}"), "example", "ads_tracking"),
        );
        deliver_sampled(
            &mut sampler,
            21_000,
            &event(&format!("next{suffix}"), "example", "ads_tracking"),
        );

        assert_eq!(
            delivered_for(suffix),
            vec![
                (format!("r0{suffix}"), 0),
                (format!("r1{suffix}"), 0),
                (format!("next{suffix}"), 3),
            ],
            "two suppressed before the restart and one after, reported together"
        );
    }

    /// The test hooks drive their own sampler: they reject zero limits, refuse
    /// to emit before a configure, and a configure starts a clean window.
    #[test]
    fn test_sampler_hooks_validate_and_reset() {
        let _guard = lock();
        let _cb = RecordingCallback::install();
        let suffix = ".hook-reset.example";
        *TEST_SAMPLER.lock().unwrap() = None;

        assert!(!test_sampler_emit_at(0, "x.hook-reset.example", "r", "c"));
        assert!(!test_sampler_configure(0, 1_000));
        assert!(!test_sampler_configure(2, 0));
        assert!(test_sampler_configure(2, 1_000));
        for i in 0..3 {
            assert!(test_sampler_emit_at(
                10_000,
                &format!("a{i}{suffix}"),
                "r",
                "c"
            ));
        }
        assert!(test_sampler_configure(2, 1_000));
        assert!(test_sampler_emit_at(
            10_000,
            &format!("b{suffix}"),
            "r",
            "c"
        ));

        assert_eq!(
            delivered_for(suffix),
            vec![
                (format!("a0{suffix}"), 0),
                (format!("a1{suffix}"), 0),
                (format!("b{suffix}"), 0),
            ],
            "a reconfigure discards the previous window and its suppression"
        );
        *TEST_SAMPLER.lock().unwrap() = None;
    }

    /// The consumer thread runs the production sampler on the monotonic clock,
    /// so a burst far above the budget reaches the host only up to the budget
    /// of the windows it spans.
    #[test]
    fn consumer_applies_the_budget_to_a_burst() {
        let _guard = lock();
        let _cb = RecordingCallback::install();
        let suffix = ".consumer-burst.example";
        let started = Instant::now();
        for i in 0..200 {
            publish_blocked_event(&format!("q{i}{suffix}"), "example", "ads_tracking");
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        while delivered_for(suffix).is_empty() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(50));
        let delivered = delivered_for(suffix);
        assert!(!delivered.is_empty(), "the consumer must deliver the burst");
        // A burst shorter than one window can straddle at most two windows.
        if started.elapsed() < Duration::from_millis(900) {
            assert!(
                delivered.len() <= 2 * BLOCKED_LOG_LIMIT_PER_WINDOW as usize,
                "a burst shorter than a window must stay within two budgets: {}",
                delivered.len()
            );
        }
    }

    /// Single combined test for the lazy-open / shared-slot contract.
    /// Per-test isolation would require resetting the module statics, but
    /// LMDB forbids reopening the same env while any previous handle is
    /// still alive, and the `ALLOWLIST` slot is a process-lifetime
    /// singleton. Driving both assertions in one sequence keeps the heed
    /// refusal out of the way.
    #[test]
    fn lazy_open_contract() {
        let _guard = lock();
        // No path registered → None. A prior test may have populated the
        // slots, so reset both first. That is safe because the old Arc drops
        // before a new env opens.
        *allowlist_path_slot().lock().unwrap() = None;
        allowlist_slot().store(Arc::new(None));
        let out = get_or_open_allowlist().expect("no error on missing path");
        assert!(out.is_none(), "expected None when no path registered");

        // Register a path, lazy-open and write. The slot `decide()` reads
        // must hold the same handle.
        let tmp = tempfile::TempDir::new().unwrap();
        set_allowlist_path(tmp.path());
        let db = get_or_open_allowlist()
            .expect("lazy open ok")
            .expect("returned handle");
        let name = crate::lmdb::DomainName::new("example.com").unwrap();
        db.replace_domains(std::slice::from_ref(&name)).unwrap();

        let slot_view = allowlist_slot().load();
        let handle = slot_view
            .as_ref()
            .as_ref()
            .expect("allowlist slot populated");
        assert_eq!(handle.list_domains().unwrap(), ["example.com"]);

        // Startup path: Swift registered the path, but no UI allowlist call
        // opened the env before DNS queries arrived.
        drop(slot_view);
        drop(db);
        allowlist_slot().store(Arc::new(None));
        let block_dir = tmp.path().join("blocked.db");
        let blocked = crate::lmdb::containment::test_support::create_env(&block_dir).unwrap();
        blocked.insert_batch(std::slice::from_ref(&name)).unwrap();
        drop(blocked);
        let cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![crate::lmdb::BlocklistEntry {
                tag: "test".into(),
                db_path: block_dir.clone(),
                action: serde_json::from_str("\"null\"").unwrap(),
            }],
        };
        assert_eq!(
            reload_from_config(&cfg, "test-allowlist-lazy-query"),
            ReloadOutcome::Applied
        );
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::SVCB,
        ] {
            assert!(matches!(decide("example.com", qtype), BlockDecision::Allow));
        }

        allowlist_slot().store(Arc::new(None));
        BLOCKLIST
            .get()
            .unwrap()
            .store(Arc::new(MultiCategoryDb::new()));
        db_cache().lock().unwrap().remove(&block_dir);
    }

    /// Builds a blocklist snapshot containing `domain` and an allowlist path
    /// that can never be opened, then returns the blocklist directory so the
    /// caller can evict it from the env cache.
    #[cfg(test)]
    fn seed_unopenable_allowlist_with_blocklist(temp: &Path, domain: &str) -> PathBuf {
        let corrupt = temp.join("allowlist.db");
        std::fs::write(&corrupt, b"not an lmdb env directory").unwrap();
        set_allowlist_path(&corrupt);

        let block_dir = temp.join("blocked.db");
        let db = crate::lmdb::containment::test_support::create_env(&block_dir).unwrap();
        db.insert_batch(&[DomainName::new(domain).unwrap()])
            .unwrap();
        drop(db);
        let cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![crate::lmdb::BlocklistEntry {
                tag: "test".into(),
                db_path: block_dir.clone(),
                action: crate::lmdb::BlockAction::Nxdomain,
            }],
        };
        assert_eq!(
            reload_from_config(&cfg, "test-degraded-allowlist"),
            ReloadOutcome::Applied
        );
        block_dir
    }

    #[cfg(test)]
    fn clear_filtering_state(block_dir: &Path) {
        allowlist_slot().store(Arc::new(None));
        *allowlist_path_slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        if let Some(slot) = BLOCKLIST.get() {
            slot.store(Arc::new(MultiCategoryDb::new()));
        }
        db_cache()
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(block_dir);
    }

    /// A filtering database is not a security boundary: when the allowlist
    /// cannot be read the resolver must keep answering, using the blocklist
    /// alone, instead of failing the query.
    #[test]
    fn decision_with_unopenable_allowlist_degrades_to_blocklist() {
        let _guard = lock();
        let tmp = tempfile::TempDir::new().unwrap();
        let block_dir = seed_unopenable_allowlist_with_blocklist(tmp.path(), "ads.example");

        assert!(
            matches!(
                decide("ads.example", RecordType::A),
                BlockDecision::Nxdomain
            ),
            "an unreadable allowlist must not stop the blocklist from filtering"
        );
        assert!(
            matches!(decide("safe.example", RecordType::A), BlockDecision::Allow),
            "an unreadable allowlist must behave as an empty allowlist"
        );

        clear_filtering_state(&block_dir);
    }

    /// `AllowlistDb::open` sets up a write transaction, so retrying it on
    /// every query turns a broken allowlist into a per-query cost. Inside the
    /// cooldown the query path must not touch `mdb_env_open` at all.
    #[test]
    fn failed_allowlist_open_is_backed_off() {
        let _guard = lock();
        let tmp = tempfile::TempDir::new().unwrap();
        let block_dir = seed_unopenable_allowlist_with_blocklist(tmp.path(), "ads.example");
        take_allowlist_open_attempts();

        for _ in 0..5 {
            let _ = decide("safe.example", RecordType::A);
        }
        assert_eq!(
            take_allowlist_open_attempts(),
            1,
            "queries inside the backoff window must not retry mdb_env_open"
        );

        // A management call is user-driven and must still surface the error,
        // which means it always attempts the open.
        assert!(get_or_open_allowlist().is_err());
        assert_eq!(
            take_allowlist_open_attempts(),
            1,
            "a management call must attempt the open even during cooldown"
        );

        clear_filtering_state(&block_dir);
    }

    #[test]
    fn cached_db_dropped_when_path_inode_changes() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let db_dir = temp.path().join("category.db");
        drop(crate::lmdb::containment::test_support::create_env(&db_dir).unwrap());

        let entry = BlocklistEntry {
            tag: "test".into(),
            db_path: db_dir.clone(),
            action: BlockAction::Nxdomain,
        };
        let cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![entry.clone()],
        };
        build_db_from_config(&cfg, "test-load1");
        let inode1 = {
            let cache = db_cache().lock().unwrap();
            cache
                .get(&db_dir)
                .map(|c| c.identity.env.ino)
                .expect("first load cached")
        };

        // In-place swap: rename the directory away and put a new env at the
        // same path.
        let old = temp.path().join("category.db.old");
        std::fs::rename(&db_dir, &old).unwrap();
        let replacement = temp.path().join("category.db.new");
        drop(crate::lmdb::containment::test_support::create_env(&replacement).unwrap());
        std::fs::rename(&replacement, &db_dir).unwrap();

        // The inode changed, so the cache must not reuse the env.
        build_db_from_config(&cfg, "test-load2");
        let inode2 = {
            let cache = db_cache().lock().unwrap();
            cache
                .get(&db_dir)
                .map(|c| c.identity.env.ino)
                .expect("second load cached")
        };
        assert_ne!(
            inode1, inode2,
            "post-rename reload must drop stale cached env and reopen"
        );

        // The tempdir drops at the end of the test, so remove its cache entry
        // or later tests calling `build_db_from_config` inherit a stale path.
        db_cache().lock().unwrap().remove(&db_dir);
    }

    #[test]
    fn cached_db_reuse_applies_current_metadata() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let db_dir = temp.path().join("category.db");
        let entry = BlocklistEntry {
            tag: "old-tag".into(),
            db_path: db_dir.clone(),
            action: BlockAction::Nxdomain,
        };
        let db = crate::lmdb::containment::test_support::create_env(&db_dir).unwrap();
        db.insert_batch(&[DomainName::new("ads.example").unwrap()])
            .unwrap();
        drop(db);

        let first_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![entry],
        };
        let first = build_db_from_config(&first_cfg, "test-metadata1");
        let first_match = first
            .check_domain(&DomainName::new("ads.example").unwrap())
            .expect("first load should match");
        assert_eq!(first_match.tag, "old-tag");
        assert_eq!(first_match.action, BlockAction::Nxdomain);

        let second_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![BlocklistEntry {
                tag: "new-tag".into(),
                db_path: db_dir.clone(),
                action: BlockAction::Localhost,
            }],
        };
        let second = build_db_from_config(&second_cfg, "test-metadata2");
        let second_match = second
            .check_domain(&DomainName::new("ads.example").unwrap())
            .expect("second load should match");
        assert_eq!(second_match.tag, "new-tag");
        assert_eq!(second_match.action, BlockAction::Localhost);

        db_cache().lock().unwrap().remove(&db_dir);
    }

    #[test]
    fn reload_applies_new_versioned_db_while_previous_snapshot_is_live() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let first_dir = temp.path().join("category.111.db");
        let second_dir = temp.path().join("category.222.db");

        let create_db = |path: &Path, domain: &str| {
            let db = crate::lmdb::containment::test_support::create_env(path).unwrap();
            db.insert_batch(&[DomainName::new(domain).unwrap()])
                .unwrap();
        };
        let cfg = |path: &Path| crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![BlocklistEntry {
                tag: "test".into(),
                db_path: path.to_path_buf(),
                action: BlockAction::Nxdomain,
            }],
        };

        create_db(&first_dir, "old.example");
        let first_cfg = cfg(&first_dir);
        assert_eq!(
            reload_from_config(&first_cfg, "test-reload1"),
            ReloadOutcome::Applied
        );
        assert!(matches!(
            decide("old.example", RecordType::A),
            BlockDecision::Nxdomain
        ));

        create_db(&second_dir, "new.example");
        let second_cfg = cfg(&second_dir);
        assert_eq!(
            reload_from_config(&second_cfg, "test-reload2"),
            ReloadOutcome::Applied,
            "versioned path reload must not be blocked by the previous live env"
        );
        assert!(matches!(
            decide("old.example", RecordType::A),
            BlockDecision::Allow
        ));
        assert!(matches!(
            decide("new.example", RecordType::A),
            BlockDecision::Nxdomain
        ));

        BLOCKLIST
            .get()
            .unwrap()
            .store(Arc::new(MultiCategoryDb::new()));
        let mut cache = db_cache().lock().unwrap();
        cache.remove(&first_dir);
        cache.remove(&second_dir);
    }

    #[test]
    fn reload_keeps_previous_snapshot_when_open_fails() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let good_dir = temp.path().join("good.db");
        drop(crate::lmdb::containment::test_support::create_env(&good_dir).unwrap());

        let good_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![BlocklistEntry {
                tag: "good".into(),
                db_path: good_dir.clone(),
                action: BlockAction::Nxdomain,
            }],
        };
        assert_eq!(
            reload_from_config(&good_cfg, "test-good"),
            ReloadOutcome::Applied
        );
        assert_eq!(BLOCKLIST.get().unwrap().load().database_count(), 1);

        let bad_path = temp.path().join("bad.db");
        std::fs::write(&bad_path, b"not a directory").unwrap();
        let bad_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![BlocklistEntry {
                tag: "bad".into(),
                db_path: bad_path,
                action: BlockAction::Nxdomain,
            }],
        };
        assert_eq!(
            reload_from_config(&bad_cfg, "test-bad"),
            ReloadOutcome::KeptPrevious { open_failed: 1 }
        );
        assert_eq!(
            BLOCKLIST.get().unwrap().load().database_count(),
            1,
            "failed reload must keep the previous live snapshot"
        );

        assert_eq!(
            reload_from_config(&good_cfg, "test-reapply"),
            ReloadOutcome::Applied
        );
        for index in 0..3 {
            let candidate_dir = temp.path().join(format!("candidate-{index}.db"));
            drop(crate::lmdb::containment::test_support::create_env(&candidate_dir).unwrap());
            let mut candidate = bad_cfg.clone();
            let mut entry = good_cfg.blocklists[0].clone();
            entry.db_path = candidate_dir.clone();
            candidate.blocklists.push(entry);
            assert_eq!(
                reload_from_config(&candidate, "test-rejected-candidate"),
                ReloadOutcome::KeptPrevious { open_failed: 1 }
            );
            assert!(
                !db_cache().lock().unwrap().contains_key(&candidate_dir),
                "rejected candidate handles must not accumulate"
            );
            assert_eq!(
                reload_from_config(&good_cfg, "test-reapply-after-candidate"),
                ReloadOutcome::Applied
            );
        }

        BLOCKLIST
            .get()
            .unwrap()
            .store(Arc::new(MultiCategoryDb::new()));
        db_cache().lock().unwrap().remove(&good_dir);
    }

    #[test]
    fn reload_keeps_previous_snapshot_when_db_path_is_missing() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let good_dir = temp.path().join("good.db");
        drop(crate::lmdb::containment::test_support::create_env(&good_dir).unwrap());

        let good_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![BlocklistEntry {
                tag: "good".into(),
                db_path: good_dir.clone(),
                action: BlockAction::Nxdomain,
            }],
        };
        assert_eq!(
            reload_from_config(&good_cfg, "test-missing-good"),
            ReloadOutcome::Applied
        );

        let missing_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![BlocklistEntry {
                tag: "missing".into(),
                db_path: temp.path().join("missing.db"),
                action: BlockAction::Nxdomain,
            }],
        };
        let outcome = reload_from_config(&missing_cfg, "test-missing-bad");
        assert_eq!(outcome, ReloadOutcome::PendingMissing { missing: 1 });
        assert!(
            outcome.accepted(),
            "a not-yet-downloaded DB must not be reported as a hard failure"
        );
        assert_eq!(
            BLOCKLIST.get().unwrap().load().database_count(),
            1,
            "missing DB path must not publish an empty snapshot"
        );

        assert_eq!(
            reload_from_config(&good_cfg, "test-reapply-after-missing"),
            ReloadOutcome::Applied
        );

        BLOCKLIST
            .get()
            .unwrap()
            .store(Arc::new(MultiCategoryDb::new()));
        db_cache().lock().unwrap().remove(&good_dir);
    }

    #[test]
    fn reload_treats_empty_selected_directory_as_pending_with_live_snapshot() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let good_dir = temp.path().join("good.db");
        let pending_dir = temp.path().join("pending.db");
        drop(crate::lmdb::containment::test_support::create_env(&good_dir).unwrap());
        std::fs::create_dir_all(&pending_dir).unwrap();

        let entry = |name: &str, path: PathBuf| BlocklistEntry {
            tag: name.into(),
            db_path: path,
            action: BlockAction::Nxdomain,
        };
        let cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![
                entry("good", good_dir.clone()),
                entry("pending", pending_dir),
            ],
        };

        reset_for_tests(&[&good_dir]);
        assert_eq!(
            reload_from_config(&cfg, "test-empty-dir-first"),
            ReloadOutcome::Applied
        );
        assert_eq!(BLOCKLIST.get().unwrap().load().database_count(), 1);

        let second = reload_from_config(&cfg, "test-empty-dir-second");
        assert_eq!(second, ReloadOutcome::PendingMissing { missing: 1 });
        assert!(second.accepted());
        assert_eq!(
            BLOCKLIST.get().unwrap().load().database_count(),
            1,
            "the previous snapshot must stay live while the database download is pending"
        );

        reset_for_tests(&[&good_dir]);
    }

    #[test]
    fn reload_reports_corrupt_ahead_of_missing() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let good_dir = temp.path().join("good.db");
        drop(crate::lmdb::containment::test_support::create_env(&good_dir).unwrap());

        let entry = |name: &str, path: PathBuf| BlocklistEntry {
            tag: name.into(),
            db_path: path,
            action: BlockAction::Nxdomain,
        };

        let good_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![entry("good", good_dir.clone())],
        };
        assert_eq!(
            reload_from_config(&good_cfg, "test-mixed-good"),
            ReloadOutcome::Applied
        );

        let corrupt_path = temp.path().join("corrupt.db");
        std::fs::write(&corrupt_path, b"not a directory").unwrap();
        let mixed_cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![
                entry("corrupt", corrupt_path),
                entry("missing", temp.path().join("missing.db")),
            ],
        };
        let outcome = reload_from_config(&mixed_cfg, "test-mixed-bad");
        assert_eq!(outcome, ReloadOutcome::KeptPrevious { open_failed: 1 });
        assert!(
            !outcome.accepted(),
            "a corrupt DB stays a hard failure even alongside a missing one"
        );

        BLOCKLIST
            .get()
            .unwrap()
            .store(Arc::new(MultiCategoryDb::new()));
        db_cache().lock().unwrap().remove(&good_dir);
    }

    #[test]
    fn reload_keeps_previous_snapshot_when_stale_reopen_fails() {
        let _guard = lock();
        use crate::lmdb::{BlockAction, BlocklistEntry};
        use tempfile::TempDir;

        let temp = TempDir::new().unwrap();
        let db_dir = temp.path().join("stale.db");
        drop(crate::lmdb::containment::test_support::create_env(&db_dir).unwrap());

        let cfg = crate::lmdb::BlocklistConfig {
            enabled: true,
            blocklists: vec![BlocklistEntry {
                tag: "stale".into(),
                db_path: db_dir.clone(),
                action: BlockAction::Nxdomain,
            }],
        };
        assert_eq!(
            reload_from_config(&cfg, "test-stale-good"),
            ReloadOutcome::Applied
        );
        assert_eq!(BLOCKLIST.get().unwrap().load().database_count(), 1);

        let old = temp.path().join("stale.db.old");
        std::fs::rename(&db_dir, &old).unwrap();
        std::fs::write(&db_dir, b"not an lmdb directory").unwrap();

        assert_eq!(
            reload_from_config(&cfg, "test-stale-bad"),
            ReloadOutcome::KeptPrevious { open_failed: 1 }
        );
        assert_eq!(
            BLOCKLIST.get().unwrap().load().database_count(),
            1,
            "stale reopen failure must not publish an empty snapshot"
        );

        BLOCKLIST
            .get()
            .unwrap()
            .store(Arc::new(MultiCategoryDb::new()));
        db_cache().lock().unwrap().remove(&db_dir);
    }

    /// `<tmp>/MacDNS/{state.json, blocklists/allowlist.db}`, the layout the
    /// Agent registers with `blocklist::set_allowlist_path`.
    struct AllowlistLayout {
        tmp: tempfile::TempDir,
        state: PathBuf,
        blocklists: PathBuf,
        allowlist: PathBuf,
    }

    impl AllowlistLayout {
        fn new() -> Self {
            let tmp = tempfile::TempDir::new().unwrap();
            let base = tmp.path().join("MacDNS");
            let blocklists = base.join("blocklists");
            std::fs::create_dir_all(&blocklists).unwrap();
            reset_allowlist_slots();
            let allowlist = blocklists.join("allowlist.db");
            set_allowlist_path(&allowlist);
            Self {
                state: base.join("state.json"),
                blocklists,
                allowlist,
                tmp,
            }
        }

        fn outside(&self, name: &str) -> PathBuf {
            let dir = self.tmp.path().join("outside");
            std::fs::create_dir_all(&dir).unwrap();
            dir.join(name)
        }

        fn write_state(&self, entries: &[(&str, bool)]) {
            let allowlist: Vec<serde_json::Value> = entries
                .iter()
                .enumerate()
                .map(|(index, (domain, enabled))| {
                    serde_json::json!({
                        "id": format!("00000000-0000-4000-8000-{index:012X}"),
                        "domain": domain,
                        "enabled": enabled,
                    })
                })
                .collect();
            let document = serde_json::json!({ "configRevision": 1, "allowlist": allowlist });
            std::fs::write(&self.state, document.to_string()).unwrap();
        }
    }

    fn reset_allowlist_slots() {
        allowlist_slot().store(Arc::new(None));
        *allowlist_path_slot()
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = None;
        clear_allowlist_open_failure();
    }

    fn listed_allowlist() -> Vec<String> {
        let mut listed = get_or_open_allowlist()
            .unwrap()
            .unwrap()
            .list_domains()
            .unwrap();
        listed.sort();
        listed
    }

    fn synced(outcome: AllowlistSyncOutcome) -> (Vec<String>, Vec<String>) {
        match outcome {
            AllowlistSyncOutcome::Synced { added, removed } => (added, removed),
            other => panic!("expected a sync, got {other:?}"),
        }
    }

    fn assert_containment_refusal(outcome: AllowlistSyncOutcome, label: &str) {
        assert!(
            matches!(
                outcome,
                AllowlistSyncOutcome::Refused(AllowlistSyncRefusal::Lmdb(
                    BlocklistError::Containment(_)
                ))
            ),
            "{label}: expected a containment refusal, got {outcome:?}"
        );
    }

    fn names(domains: &[&str]) -> Vec<DomainName> {
        domains
            .iter()
            .map(|d| DomainName::new(d).unwrap())
            .collect()
    }

    fn data_mdb(env: &Path) -> Vec<u8> {
        std::fs::read(env.join("data.mdb")).unwrap()
    }

    /// An allowlist env outside the tree holding `ext.example`, with its
    /// `data.mdb` bytes once no handle is open on it.
    fn external_allowlist(path: &Path) -> Vec<u8> {
        let root = open_trusted_blocklists_root(path.parent().unwrap(), true).unwrap();
        let (db, _) = AllowlistDb::open_verified(&root, path.file_name().unwrap()).unwrap();
        db.replace_domains(&names(&["ext.example"])).unwrap();
        drop(db);
        data_mdb(path)
    }

    #[test]
    fn allowlist_sync_writes_enabled_entries_and_republishes_an_unchanged_set() {
        let _guard = lock();
        let layout = AllowlistLayout::new();
        replace_allowlist_verified(&names(&["stale.example"])).unwrap();

        layout.write_state(&[
            ("b.example", true),
            ("off.example", false),
            ("A.example", true),
        ]);
        let (added, removed) = synced(sync_allowlist_from_state(&layout.state));
        assert_eq!(added, ["a.example", "b.example"]);
        assert_eq!(removed, ["stale.example"]);
        assert_eq!(listed_allowlist(), ["a.example", "b.example"]);

        // F1D-03: an unchanged set is published again. Every committed
        // write moves an LMDB meta page to a new transaction id.
        let before = data_mdb(&layout.allowlist);
        let (added, removed) = synced(sync_allowlist_from_state(&layout.state));
        assert!(added.is_empty() && removed.is_empty());
        assert_ne!(
            data_mdb(&layout.allowlist),
            before,
            "unchanged set was not published"
        );
        assert_eq!(listed_allowlist(), ["a.example", "b.example"]);

        std::fs::remove_file(&layout.state).unwrap();
        let (added, removed) = synced(sync_allowlist_from_state(&layout.state));
        assert!(added.is_empty());
        assert_eq!(removed, ["a.example", "b.example"]);
        assert_eq!(listed_allowlist(), Vec::<String>::new());
        reset_allowlist_slots();
    }

    #[test]
    fn allowlist_sync_refuses_an_unusable_state_without_touching_lmdb() {
        let _guard = lock();
        let layout = AllowlistLayout::new();
        layout.write_state(&[("keep.example", true)]);
        synced(sync_allowlist_from_state(&layout.state));
        let before = data_mdb(&layout.allowlist);

        let mut oversized = br#"{"allowlist":[]}"#.to_vec();
        oversized.resize(16 * 1024 * 1024 + 1, b' ');
        let bad_domain = r#"{"allowlist":[{"id":"00000000-0000-4000-8000-000000000001","domain":"a..b","enabled":true}]}"#;
        let cases: [(&str, Vec<u8>); 5] = [
            ("16 MiB + 1", oversized),
            ("invalid JSON", br#"{"allowlist": ["#.to_vec()),
            (
                "future schema",
                br#"{"schemaVersion":99,"allowlist":[]}"#.to_vec(),
            ),
            (
                "malformed allowlist",
                br#"{"allowlist":{"domain":"x"}}"#.to_vec(),
            ),
            ("unstorable domain", bad_domain.as_bytes().to_vec()),
        ];
        for (label, bytes) in cases {
            std::fs::write(&layout.state, &bytes).unwrap();
            let outcome = sync_allowlist_from_state(&layout.state);
            match (label, &outcome) {
                (
                    "16 MiB + 1",
                    AllowlistSyncOutcome::Refused(AllowlistSyncRefusal::FileTooLarge(n)),
                ) => {
                    assert_eq!(*n, 16 * 1024 * 1024 + 1)
                }
                ("16 MiB + 1", _) => panic!("{label}: got {outcome:?}"),
                (_, AllowlistSyncOutcome::Refused(_)) => {}
                (_, _) => panic!("{label}: got {outcome:?}"),
            }
            assert_eq!(data_mdb(&layout.allowlist), before, "{label} touched LMDB");
            assert_eq!(listed_allowlist(), ["keep.example"], "{label}");
        }
        reset_allowlist_slots();
    }

    #[test]
    fn allowlist_cold_open_refuses_a_symlinked_env_or_root() {
        let _guard = lock();
        for symlink_at_root in [false, true] {
            let layout = AllowlistLayout::new();
            layout.write_state(&[("new.example", true)]);
            let label = if symlink_at_root {
                "blocklists/"
            } else {
                "allowlist.db"
            };
            let external = if symlink_at_root {
                let moved = layout.outside("blocklists");
                std::fs::create_dir_all(&moved).unwrap();
                std::fs::remove_dir(&layout.blocklists).unwrap();
                std::os::unix::fs::symlink(&moved, &layout.blocklists).unwrap();
                moved.join("allowlist.db")
            } else {
                let moved = layout.outside("allowlist.db");
                std::os::unix::fs::symlink(&moved, &layout.allowlist).unwrap();
                moved
            };
            let before = external_allowlist(&external);

            assert_containment_refusal(sync_allowlist_from_state(&layout.state), label);
            assert!(
                matches!(
                    replace_allowlist_verified(&names(&["new.example"])),
                    Err(BlocklistError::Containment(_))
                ),
                "{label}: replace followed the symlink"
            );
            assert!(allowlist_slot().load().is_none(), "{label}: handle cached");
            assert_eq!(
                data_mdb(&external),
                before,
                "{label}: external allowlist changed"
            );
            reset_allowlist_slots();
        }
    }

    #[test]
    fn allowlist_cached_handle_is_evicted_when_its_env_leaves_the_tree() {
        let _guard = lock();
        for symlink_at_root in [false, true] {
            for via_sync in [true, false] {
                let label = format!(
                    "symlink at {}, {}",
                    if symlink_at_root {
                        "blocklists/"
                    } else {
                        "allowlist.db"
                    },
                    if via_sync { "sync" } else { "replace" }
                );
                let layout = AllowlistLayout::new();
                layout.write_state(&[("old.example", true)]);
                synced(sync_allowlist_from_state(&layout.state));
                assert!(allowlist_slot().load().is_some(), "{label}: not cached");

                let (moved, external) = if symlink_at_root {
                    let moved = layout.outside("blocklists");
                    std::fs::rename(&layout.blocklists, &moved).unwrap();
                    std::os::unix::fs::symlink(&moved, &layout.blocklists).unwrap();
                    (moved.clone(), moved.join("allowlist.db"))
                } else {
                    let moved = layout.outside("allowlist.db");
                    std::fs::rename(&layout.allowlist, &moved).unwrap();
                    std::os::unix::fs::symlink(&moved, &layout.allowlist).unwrap();
                    (moved.clone(), moved)
                };
                let before = data_mdb(&external);

                layout.write_state(&[("new.example", true)]);
                if via_sync {
                    assert_containment_refusal(sync_allowlist_from_state(&layout.state), &label);
                } else {
                    assert!(
                        matches!(
                            replace_allowlist_verified(&names(&["new.example"])),
                            Err(BlocklistError::Containment(_))
                        ),
                        "{label}: replace wrote through the cached handle"
                    );
                }
                assert!(allowlist_slot().load().is_none(), "{label}: handle kept");

                // The cold open that follows refuses the symlink as well.
                assert_containment_refusal(sync_allowlist_from_state(&layout.state), &label);
                assert!(replace_allowlist_verified(&names(&["new.example"])).is_err());
                assert_eq!(
                    data_mdb(&external),
                    before,
                    "{label}: external allowlist changed"
                );
                assert!(moved.exists());
                reset_allowlist_slots();
            }
        }
    }

    fn entry_at(db_path: &Path) -> crate::lmdb::BlocklistEntry {
        crate::lmdb::BlocklistEntry {
            tag: "test".into(),
            db_path: db_path.to_path_buf(),
            action: BlockAction::Nxdomain,
        }
    }

    fn config_at(paths: &[&Path]) -> BlocklistConfig {
        BlocklistConfig {
            enabled: true,
            blocklists: paths.iter().map(|path| entry_at(path)).collect(),
        }
    }

    fn create_blocklist(path: &Path, domain: &str) {
        let db = crate::lmdb::containment::test_support::create_env(path).unwrap();
        db.insert_batch(&[DomainName::new(domain).unwrap()])
            .unwrap();
    }

    fn cached_handle(path: &Path) -> Arc<BlocklistDb> {
        db_cache().lock().unwrap()[path].db.clone()
    }

    #[test]
    fn second_reload_reuses_the_env_while_the_first_snapshot_is_live() {
        let _guard = lock();
        let tmp = tempfile::TempDir::new().unwrap();
        let blocklists = tmp.path().join("blocklists");
        let env = blocklists.join("sub").join("cat.111.db");
        create_blocklist(&env, "ads.example");
        let cfg = config_at(&[&env]);

        assert_eq!(
            reload_from_config_in(&cfg, &blocklists, "test-reuse-1"),
            ReloadOutcome::Applied
        );
        let first = cached_handle(&env);
        let live = BLOCKLIST.get().unwrap().load_full();
        for source in ["test-reuse-configure", "test-reuse-reload"] {
            assert_eq!(
                reload_from_config_in(&cfg, &blocklists, source),
                ReloadOutcome::Applied,
                "{source}"
            );
            assert!(
                Arc::ptr_eq(&first, &cached_handle(&env)),
                "{source} reopened"
            );
            let chain = open_trusted_blocklists_root(&blocklists, false)
                .unwrap()
                .descend(Path::new("sub"), false)
                .unwrap();
            let (direct, reused) = open_or_reuse_in(
                &mut db_cache().lock().unwrap(),
                &chain,
                OsStr::new("cat.111.db"),
            )
            .unwrap();
            assert!(reused, "{source}: direct open reopened");
            assert!(
                Arc::ptr_eq(&first, &direct),
                "{source}: direct open reopened"
            );
            assert!(matches!(
                decide("ads.example", RecordType::A),
                BlockDecision::Nxdomain
            ));
        }
        drop(live);
        reset_for_tests(&[&env]);
    }

    #[test]
    fn reload_in_refuses_envs_behind_symlinks_or_outside_the_root() {
        let _guard = lock();
        let tmp = tempfile::TempDir::new().unwrap();
        let blocklists = tmp.path().join("blocklists");
        let good = blocklists.join("good.db");
        create_blocklist(&good, "good.example");
        let outside = tmp.path().join("outside");
        let external_env = outside.join("ext.db");
        create_blocklist(&external_env, "ext.example");
        let before = data_mdb(&external_env);

        let linked_env = blocklists.join("linked.db");
        std::os::unix::fs::symlink(&external_env, &linked_env).unwrap();
        let linked_subdir = blocklists.join("sub");
        std::os::unix::fs::symlink(&outside, &linked_subdir).unwrap();
        let data_link_env = blocklists.join("data-link.db");
        std::fs::create_dir_all(&data_link_env).unwrap();
        std::os::unix::fs::symlink(
            external_env.join("data.mdb"),
            data_link_env.join("data.mdb"),
        )
        .unwrap();

        assert_eq!(
            reload_from_config_in(&config_at(&[&good]), &blocklists, "test-contain-good"),
            ReloadOutcome::Applied
        );
        let refused: [(&str, PathBuf); 4] = [
            ("symlinked env", linked_env),
            ("symlinked subdirectory", linked_subdir.join("ext.db")),
            ("symlinked data.mdb", data_link_env),
            ("env outside the root", external_env.clone()),
        ];
        for (label, path) in refused {
            assert_eq!(
                reload_from_config_in(&config_at(&[&path]), &blocklists, label),
                ReloadOutcome::KeptPrevious { open_failed: 1 },
                "{label}"
            );
            assert!(
                !db_cache().lock().unwrap().contains_key(&path),
                "{label} cached"
            );
            assert!(matches!(
                decide("good.example", RecordType::A),
                BlockDecision::Nxdomain
            ));
        }
        assert_eq!(data_mdb(&external_env), before);

        let symlinked_root = tmp.path().join("linked-blocklists");
        std::os::unix::fs::symlink(&blocklists, &symlinked_root).unwrap();
        assert_eq!(
            reload_from_config_in(
                &config_at(&[&symlinked_root.join("good.db")]),
                &symlinked_root,
                "test-contain-root"
            ),
            ReloadOutcome::KeptPrevious { open_failed: 1 }
        );
        reset_for_tests(&[&good]);
    }

    #[test]
    fn reload_in_reports_a_missing_root_or_env_as_pending() {
        let _guard = lock();
        let tmp = tempfile::TempDir::new().unwrap();
        let blocklists = tmp.path().join("blocklists");
        let good = tmp.path().join("other").join("good.db");
        create_blocklist(&good, "good.example");
        assert_eq!(
            reload_from_config(&config_at(&[&good]), "test-pending-good"),
            ReloadOutcome::Applied
        );
        for (label, path) in [
            ("missing root", blocklists.join("cat.db")),
            (
                "missing subdirectory",
                blocklists.join("sub").join("cat.db"),
            ),
        ] {
            assert_eq!(
                reload_from_config_in(&config_at(&[&path]), &blocklists, label),
                ReloadOutcome::PendingMissing { missing: 1 },
                "{label}"
            );
            std::fs::create_dir_all(&blocklists).unwrap();
        }
        reset_for_tests(&[&good]);
    }

    /// heed refuses a second open of a live path before reading the file, so
    /// a refresh must not take that refusal as proof the env on disk is
    /// valid: digest reuse and a 304 would keep pointing `.current` at a
    /// `data.mdb` nobody verified.
    #[test]
    fn validate_refuses_a_live_env_whose_data_mdb_was_replaced() {
        use crate::lmdb::paths::{current_db_matches_in, publish_current_db_path_in};
        let _guard = lock();
        let tmp = tempfile::TempDir::new().unwrap();
        let blocklists = tmp.path().join("blocklists");
        let digest = "a".repeat(64);
        let version = OsString::from(format!("cat.{digest}.db"));
        let env = blocklists.join(&version);
        create_blocklist(&env, "ads.example");
        let donor = tmp.path().join("donor.db");
        create_blocklist(&donor, "other.example");
        let root = open_trusted_blocklists_root(&blocklists, false).unwrap();
        let base = OsStr::new("cat.db");
        publish_current_db_path_in(&root, base, &version).unwrap();
        assert_eq!(
            reload_from_config_in(&config_at(&[&env]), &blocklists, "test-swap"),
            ReloadOutcome::Applied
        );

        crate::lmdb::paths::validate_env_in(&root, &version).expect("unchanged live env");
        assert!(current_db_matches_in(&root, base, &digest));

        let staged = env.join("data.mdb.staged");
        std::fs::copy(donor.join("data.mdb"), &staged).unwrap();
        std::fs::rename(&staged, env.join("data.mdb")).unwrap();
        let replaced = crate::lmdb::paths::validate_env_in(&root, &version);
        assert!(
            replaced.is_err(),
            "replaced data.mdb accepted: {replaced:?}"
        );
        assert!(!current_db_matches_in(&root, base, &digest));

        std::fs::remove_file(env.join("data.mdb")).unwrap();
        std::os::unix::fs::symlink(donor.join("data.mdb"), env.join("data.mdb")).unwrap();
        let linked = crate::lmdb::paths::validate_env_in(&root, &version);
        assert!(
            matches!(linked, Err(BlocklistError::Containment(_))),
            "symlinked data.mdb: {linked:?}"
        );
        assert!(!current_db_matches_in(&root, base, &digest));
        reset_for_tests(&[&env]);
    }

    /// A refresh validating an env must never hold it open where a reload
    /// can collide with it: heed would refuse the reload's open and the
    /// user's change would be kept back.
    #[test]
    fn validate_racing_reload_never_fails_the_reload() {
        use std::sync::atomic::AtomicBool;
        let _guard = lock();
        let tmp = tempfile::TempDir::new().unwrap();
        let blocklists = tmp.path().join("blocklists");
        let good = blocklists.join("good.db");
        let env = blocklists.join("cat.111.db");
        create_blocklist(&good, "good.example");
        create_blocklist(&env, "ads.example");
        assert_eq!(
            reload_from_config_in(&config_at(&[&good]), &blocklists, "test-race-seed"),
            ReloadOutcome::Applied
        );

        let stop = Arc::new(AtomicBool::new(false));
        let validator = std::thread::spawn({
            let (stop, blocklists) = (stop.clone(), blocklists.clone());
            move || {
                let root = open_trusted_blocklists_root(&blocklists, false).unwrap();
                let mut failures = Vec::new();
                while !stop.load(Ordering::Relaxed) {
                    if let Err(error) =
                        crate::lmdb::paths::validate_env_in(&root, OsStr::new("cat.111.db"))
                    {
                        failures.push(error.to_string());
                    }
                }
                failures
            }
        });
        let mut outcomes = Vec::new();
        for _ in 0..200 {
            outcomes.push(reload_from_config_in(
                &config_at(&[&good, &env]),
                &blocklists,
                "test-race-with",
            ));
            outcomes.push(reload_from_config_in(
                &config_at(&[&good]),
                &blocklists,
                "test-race-without",
            ));
        }
        stop.store(true, Ordering::Relaxed);
        let validate_failures = validator.join().unwrap();
        reset_for_tests(&[&good, &env]);

        let failed: Vec<_> = outcomes
            .iter()
            .filter(|outcome| **outcome != ReloadOutcome::Applied)
            .collect();
        assert!(failed.is_empty(), "reloads kept back: {failed:?}");
        assert!(
            validate_failures.is_empty(),
            "validate failed on an unchanged env: {:?}",
            &validate_failures[..validate_failures.len().min(3)]
        );
    }
}
