// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Async blocklist download driver. It runs on the resolver's existing Tokio
//! runtime, with no rayon pool and no blocking reqwest.
//!
//! Responsibilities, per-URL:
//!   1. `download_with_cache` (primary URL, falls back to backup on failure).
//!   2. On 304 Not Modified: keep current DB only when the published LMDB is
//!      already valid.
//!   3. On 2xx: write downloaded bytes to a temp file, SHA-256 it, skip LMDB
//!      rebuild when the digest matches the previous run, otherwise rebuild the
//!      LMDB under a content-versioned path (`name.<sha256>.db`) and publish
//!      that path through the stable `name.db/.current` pointer.
//!   4. Always update `.info` with the freshest ETag + SHA-256.
//!
//! Every file operation goes through the descriptor of the trusted
//! `blocklists/` directory (`lmdb::containment`). Work that is deferred past
//! a check (cleanup, publication, removal of a scratch file) revalidates the
//! directory by name first, and when it left the tree it stops without
//! touching anything.
//!
//! Parallelism: up to `MAX_CONCURRENT` downloads in flight, driven by a
//! `futures::stream::FuturesUnordered` of per-URL futures. LMDB writes run
//! inside `tokio::task::spawn_blocking` because heed issues synchronous
//! file I/O.

use super::sources::{list_url, BlocklistUrl};
use super::Generation;
use crate::lmdb::containment::{
    list_entries, modified_at_nofollow, open_regular_file_at, open_trusted_blocklists_root,
    read_pointer_bounded_nonblocking, remove_tree_at, rename_entry_at, revalidate_named_ancestry,
    stat_at_nofollow, sync_dir_fd, EntryKind, PointerRead, VerifiedDirChain,
};
use crate::lmdb::paths::{
    current_db_matches_in, publish_current_db_path_in, remove_entry_verified, validate_env_in,
    versioned_db_name,
};
use crate::lmdb::{
    BlocklistDb, BlocklistError, DomainListParser, DownloadResult, FileMetadata, HttpDownloader,
    Result,
};
use futures::stream::{FuturesUnordered, StreamExt};
use log::{debug, error, info, warn};
use macdns_config::blocklist_catalog::Category;
use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::os::fd::BorrowedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Upper bound on concurrent in-flight downloads. Tuned to preserve refresh
/// wall-clock time without swamping hagezi's CDN.
pub(crate) const MAX_CONCURRENT: usize = 10;
const STALE_VERSIONED_DB_RETENTION: Duration = Duration::from_secs(48 * 60 * 60);
const SUSPICIOUS_COUNT_BASELINE: usize = 1_000;
const SUSPICIOUS_COUNT_FACTOR: usize = 10;

#[derive(Debug)]
pub(super) struct UpdateReport {
    pub filename: String,
    /// Stable path of the database this report is about. `None` when the
    /// failure cannot be tied to one list.
    pub db_path: Option<PathBuf>,
    pub changed: bool,
    pub error: Option<String>,
}

struct DownloadTask {
    filename: String,
    url_info: BlocklistUrl,
    /// Stable path, for reports and logs. Files are reached through `dir`.
    db_path: PathBuf,
    /// The verified directory holding `db_path`.
    dir: Arc<VerifiedDirChain>,
}

impl DownloadTask {
    fn base_name(&self) -> &OsStr {
        self.db_path
            .file_name()
            .expect("download tasks are built from a file name")
    }
}

/// Every list file of the catalog, once each in catalog order, with its URLs
/// and the stable path of its database, `{identifier}_{file}.db`. It covers
/// every level the App offers, selected or not, so a user switching to a new
/// level does not wait for the next refresh tick.
fn planned_downloads(output_dir: &Path) -> Vec<(String, BlocklistUrl, PathBuf)> {
    let mut seen_files: HashSet<&str> = HashSet::new();
    let mut planned = Vec::new();
    for category in Category::ALL {
        for file in category.levels().iter().flat_map(|entry| entry.files) {
            if !seen_files.insert(file) {
                continue;
            }
            let db_path = output_dir.join(format!("{}_{}.db", category.identifier(), file));
            planned.push(((*file).to_owned(), list_url(file), db_path));
        }
    }
    planned
}

/// Opens `output_dir` as the trusted blocklists root, creating it when
/// missing. Its parent is trusted and created by path.
fn open_output_root(output_dir: &Path) -> Result<VerifiedDirChain> {
    if let Some(parent) = output_dir.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    open_trusted_blocklists_root(output_dir, true)
}

/// Refresh every list file of the catalog (`planned_downloads`). Writes
/// each LMDB atomically. Returns one `UpdateReport` per URL attempted.
///
/// `generation` is the scheduler generation that started this refresh. Work
/// that outlives it publishes nothing.
pub(super) async fn refresh_all(output_dir: &Path, generation: &Generation) -> Vec<UpdateReport> {
    let dir = match open_output_root(output_dir) {
        Ok(dir) => Arc::new(dir),
        Err(e) => {
            error!("blocklist scheduler: create {:?} failed: {}", output_dir, e);
            return vec![UpdateReport {
                filename: "<scheduler>".into(),
                db_path: None,
                changed: false,
                error: Some(format!("create {} failed: {}", output_dir.display(), e)),
            }];
        }
    };

    // Removes .tmp/.old leftovers a previous crash may have left behind.
    cleanup_leftovers(&dir);

    let tasks: Vec<DownloadTask> = planned_downloads(output_dir)
        .into_iter()
        .map(|(filename, url_info, db_path)| DownloadTask {
            filename,
            url_info,
            db_path,
            dir: dir.clone(),
        })
        .collect();

    info!(
        "blocklist scheduler: {} unique files to download/verify",
        tasks.len()
    );

    let downloader = match HttpDownloader::new() {
        Ok(d) => Arc::new(d),
        Err(e) => {
            error!("blocklist scheduler: HttpDownloader::new failed: {}", e);
            return tasks
                .into_iter()
                .map(|t| UpdateReport {
                    filename: t.filename,
                    db_path: Some(t.db_path),
                    changed: false,
                    error: Some(e.to_string()),
                })
                .collect();
        }
    };

    let mut in_flight = FuturesUnordered::new();
    let mut task_iter = tasks.into_iter();
    let mut reports: Vec<UpdateReport> = Vec::new();

    for _ in 0..MAX_CONCURRENT {
        if let Some(t) = task_iter.next() {
            let dl = downloader.clone();
            let task_generation = generation.clone();
            if let Ok(handle) = crate::runtime::spawn_on_current_or_global(async move {
                process_task(dl, t, task_generation).await
            }) {
                in_flight.push(handle);
            } else {
                break;
            }
        }
    }

    while let Some(joined) = in_flight.next().await {
        match joined {
            Ok(report) => reports.push(report),
            Err(e) => {
                error!("blocklist scheduler: task panicked/cancelled: {}", e);
                // The per-filename context is lost here. A panicking worker
                // is rare, and the generic report is enough to surface it.
                reports.push(UpdateReport {
                    filename: "<panicked>".into(),
                    db_path: None,
                    changed: false,
                    error: Some(e.to_string()),
                });
            }
        }
        if let Some(t) = task_iter.next() {
            let dl = downloader.clone();
            let task_generation = generation.clone();
            if let Ok(handle) = crate::runtime::spawn_on_current_or_global(async move {
                process_task(dl, t, task_generation).await
            }) {
                in_flight.push(handle);
            }
        }
    }

    reports
}

/// One-shot wrapper around `HttpDownloader::download_with_cache` that
/// normalises the three possible outcomes into a `Result`:
///
/// * Network or IO failure: `Err`
/// * `Ok(DownloadResult::Error(...))` (HTTP 4xx/5xx): `Err`
/// * `Ok(DownloadResult::NotModified | Success { .. })`: `Ok(_)`
///
/// Without this, the backup fallback in `process_task` would treat a 500 from
/// the primary CDN as a successful download (reqwest returned `Ok`) and never
/// try the backup URL.
async fn try_one_url(
    downloader: &HttpDownloader,
    url: &str,
    task: &DownloadTask,
    temp_name: &OsStr,
    unconditional: bool,
) -> std::result::Result<DownloadResult, String> {
    match downloader
        .download_with_cache(url, &task.dir, task.base_name(), temp_name, unconditional)
        .await
    {
        Ok(DownloadResult::Error(e)) => Err(e),
        Ok(other) => Ok(other),
        Err(e) => Err(e.to_string()),
    }
}

async fn process_task(
    downloader: Arc<HttpDownloader>,
    task: DownloadTask,
    generation: Generation,
) -> UpdateReport {
    let mut report = UpdateReport {
        filename: task.filename.clone(),
        db_path: Some(task.db_path.clone()),
        changed: false,
        error: None,
    };
    let base_name = task.base_name();

    // One temp name for both the primary and backup attempts. The streamer
    // writes to `.partial` and renames, so a failed primary leaves nothing at
    // the temp name, and the backup attempt writes a complete file before the
    // rename.
    let temp_name = attempt_download_name(base_name, &generation);

    // Download unconditionally whenever the cached LMDB is missing, stale or
    // corrupted. A 304 is only honest when the resolver has a valid local copy
    // to keep. Otherwise the upstream "your cache is current" answer points at
    // nothing and the category silently disappears until the next refresh.
    // Checking `current_db_matches_in` up front lets the 304 branch below
    // trust the local state without re-checking.
    let cached_metadata = downloader.load_metadata_in(&task.dir, base_name);
    let existing_valid = cached_metadata
        .as_ref()
        .and_then(|m| m.content_hash())
        .map(|digest| current_db_matches_in(&task.dir, base_name, digest))
        .unwrap_or(false);
    let unconditional = !existing_valid;

    let result = match try_one_url(
        &downloader,
        &task.url_info.primary,
        &task,
        &temp_name,
        unconditional,
    )
    .await
    {
        Ok(r) => Ok(r),
        Err(primary_err) => {
            warn!(
                "[{}] Primary download failed: {}",
                task.filename, primary_err
            );
            try_one_url(
                &downloader,
                &task.url_info.backup,
                &task,
                &temp_name,
                unconditional,
            )
            .await
            .map_err(|backup_err| {
                format!(
                    "Both primary and backup failed. Primary: {}. Backup: {}",
                    primary_err, backup_err
                )
            })
        }
    };

    let result = match result {
        Ok(r) => r,
        Err(e) => {
            error!("[{}] {}", task.filename, e);
            report.error = Some(e);
            return report;
        }
    };

    match result {
        DownloadResult::NotModified => {
            if !existing_valid {
                let msg = invalid_not_modified_error(&task.filename);
                warn!("{}", msg);
                report.error = Some(msg);
                return report;
            }
            // The stored ETag is the published version's, so a 304 means
            // upstream is back on it. A held suspicious candidate is no longer
            // consecutive and must not confirm when it reappears later.
            if let Some(mut metadata) = cached_metadata
                .filter(|m| m.pending_sha256.is_some() || m.pending_domain_count.is_some())
            {
                metadata.pending_sha256 = None;
                metadata.pending_domain_count = None;
                if let Err(e) =
                    commit_metadata_in(&generation, &downloader, &task.dir, base_name, &metadata)
                {
                    error!("[{}] {}", task.filename, e);
                    report.error = Some(e.to_string());
                }
            }
        }
        DownloadResult::Success {
            etag,
            sha256: new_digest,
        } => {
            let old_domain_count = cached_metadata.as_ref().and_then(|m| m.domain_count);

            let changed = !current_db_matches_in(&task.dir, base_name, &new_digest);

            if changed {
                match publish_or_build_changed_database(
                    &downloader,
                    &task,
                    &task.dir.path().join(&temp_name),
                    cached_metadata.as_ref(),
                    &new_digest,
                    etag.clone(),
                    &generation,
                )
                .await
                {
                    Ok(()) => report.changed = true,
                    Err(e) => report.error = Some(e),
                }
            } else {
                // Content unchanged. Only the ETag is refreshed, so the next
                // request can still use If-None-Match. Any held candidate is
                // stale now that upstream matches the published version.
                let metadata = FileMetadata {
                    etag: etag.clone(),
                    sha256: Some(new_digest),
                    md5: None,
                    domain_count: old_domain_count,
                    pending_sha256: None,
                    pending_domain_count: None,
                };
                if let Err(e) =
                    commit_metadata_in(&generation, &downloader, &task.dir, base_name, &metadata)
                {
                    error!("[{}] {}", task.filename, e);
                    report.error = Some(e.to_string());
                }
            }

            // The build only reads the download. This caller downloaded it,
            // so it is the one that removes it.
            if let Err(e) = remove_entry_verified(&task.dir, &temp_name) {
                warn!(
                    "[{}] failed to remove the downloaded list {}: {}",
                    task.filename,
                    task.dir.path().join(&temp_name).display(),
                    e
                );
            }
        }
        DownloadResult::Error(_) => {
            unreachable!("HTTP error collapsed by try_one_url");
        }
    }

    report
}

/// `temp_file` is the downloaded list. It must sit directly in the task's
/// directory, where the build opens it by name.
async fn publish_or_build_changed_database(
    downloader: &Arc<HttpDownloader>,
    task: &DownloadTask,
    temp_file: &Path,
    cached_metadata: Option<&FileMetadata>,
    new_digest: &str,
    etag: Option<String>,
    generation: &Generation,
) -> std::result::Result<(), String> {
    let old_digest = cached_metadata.and_then(|m| m.content_hash());
    let old_domain_count = cached_metadata.and_then(|m| m.domain_count);
    let base_name = task.base_name();

    let versioned_name = versioned_db_name(base_name, new_digest);
    let existing = stat_at_nofollow(task.dir.dir_fd(), &versioned_name).map_err(|e| {
        error!(
            "[{}] Failed to inspect existing DB version: {}",
            task.filename, e
        );
        e.to_string()
    })?;
    if existing.is_some() {
        match validate_env_in(&task.dir, &versioned_name) {
            Ok(()) => {
                let metadata = FileMetadata {
                    etag,
                    sha256: Some(new_digest.to_string()),
                    md5: None,
                    domain_count: old_domain_count,
                    pending_sha256: None,
                    pending_domain_count: None,
                };
                return match commit_publication_in(
                    generation,
                    downloader,
                    &task.dir,
                    base_name,
                    None,
                    &versioned_name,
                    &metadata,
                ) {
                    Ok(CommitOutcome::Committed) => {
                        info!(
                            "[{}] Re-published existing DB version (SHA-256: {})",
                            task.filename, new_digest
                        );
                        Ok(())
                    }
                    Ok(CommitOutcome::StaleGeneration) => {
                        let message = stale_generation_error(&task.filename, generation);
                        warn!("{}", message);
                        Err(message)
                    }
                    Err(e) => {
                        error!(
                            "[{}] Failed to publish database pointer: {}",
                            task.filename, e
                        );
                        Err(e.to_string())
                    }
                };
            }
            // A symlinked or swapped version is not rebuilt over: the build
            // would replace it by descriptor, but whoever planted it is still
            // racing this refresh.
            Err(e @ BlocklistError::Containment(_)) => {
                error!(
                    "[{}] Existing DB version {} is refused: {}",
                    task.filename,
                    task.dir.path().join(&versioned_name).display(),
                    e
                );
                return Err(e.to_string());
            }
            Err(e) => {
                warn!(
                    "[{}] Existing DB version {} is invalid; rebuilding: {}",
                    task.filename,
                    task.dir.path().join(&versioned_name).display(),
                    e
                );
            }
        }
    }

    if temp_file.parent() != Some(task.dir.path()) {
        return Err(format!(
            "[{}] downloaded list {} is outside {}",
            task.filename,
            temp_file.display(),
            task.dir.path().display()
        ));
    }
    let Some(src_name) = temp_file.file_name() else {
        return Err(format!(
            "[{}] downloaded list {} has no file name",
            task.filename,
            temp_file.display()
        ));
    };

    // LMDB writes are synchronous, so they run on the blocking pool instead of
    // stalling the reactor.
    let request = BuildRequest {
        dir: task.dir.clone(),
        base_name: base_name.to_os_string(),
        src_name: src_name.to_os_string(),
        digest: new_digest.to_string(),
        source: task.filename.clone(),
        cached_metadata: cached_metadata.cloned(),
        etag,
        generation: generation.clone(),
    };
    let downloader_for_build = downloader.clone();
    let build_result = tokio::task::spawn_blocking(move || {
        build_database_from_file_with_guard(&request, &downloader_for_build)
    })
    .await;

    match build_result {
        Ok(Ok(BuildOutcome::Published(domain_count))) => {
            let reason = match old_digest {
                None => "new file",
                Some(old) if old != new_digest => "content changed",
                Some(_) => "missing published DB",
            };
            info!(
                "[{}] Downloaded ({}, SHA-256: {}, domains: {})",
                task.filename, reason, new_digest, domain_count
            );
            Ok(())
        }
        Ok(Ok(BuildOutcome::SuspiciousHeld(candidate_count))) => {
            let message = format!(
                "[{}] suspicious blocklist size change: old={} new={}; holding candidate for a second identical refresh",
                task.filename,
                old_domain_count.unwrap_or_default(),
                candidate_count
            );
            warn!("{}", message);
            Err(message)
        }
        Ok(Ok(BuildOutcome::StaleGeneration)) => {
            let message = stale_generation_error(&task.filename, generation);
            warn!("{}", message);
            Err(message)
        }
        Ok(Err(e)) => {
            error!("[{}] Failed to create database: {}", task.filename, e);
            Err(e.to_string())
        }
        Err(e) => {
            error!("[{}] spawn_blocking join failed: {}", task.filename, e);
            Err(e.to_string())
        }
    }
}

/// Serializes the scheduler-generation check with the `.current` and `.info`
/// writes it authorizes. A refresh started by a generation that is already gone
/// finds the lock, fails the check, and publishes nothing. A live one writes
/// both files inside the same critical section, so the pointer and its metadata
/// always describe the same version.
static COMMIT_LOCK: crate::runtime::TimedLock = crate::runtime::TimedLock::new();

/// Acquires the publication guard.
///
/// Shared with the scheduler: retiring a generation and reloading the live
/// snapshot take this same lock, so a retirement can never land between a
/// publication's generation check and the writes that check authorized. Only
/// checks, renames and pointer writes belong inside it. Downloads and LMDB
/// builds stay outside.
pub(crate) fn commit_guard() -> crate::runtime::TimedLockGuard<'static> {
    COMMIT_LOCK.lock()
}

pub(crate) fn try_commit_guard_until(
    deadline: Instant,
) -> Option<crate::runtime::TimedLockGuard<'static>> {
    COMMIT_LOCK.try_lock_until(deadline)
}

#[derive(Debug)]
enum CommitOutcome {
    Committed,
    StaleGeneration,
}

/// Publish `versioned_name` through `base_name/.current` and write the
/// matching metadata, all inside `dir`. Only a fresh build (`built_name`)
/// replaces `versioned_name`: it is renamed over it inside the guard, so a
/// stale generation never removes or replaces a version a newer one already
/// published. Reusing a version (`None`) never removes or renames anything.
/// A symlink or other non-directory at `versioned_name` is `Containment`.
fn commit_publication_in(
    generation: &Generation,
    downloader: &HttpDownloader,
    dir: &VerifiedDirChain,
    base_name: &OsStr,
    built_name: Option<&OsStr>,
    versioned_name: &OsStr,
    metadata: &FileMetadata,
) -> Result<CommitOutcome> {
    let _guard = commit_guard();
    if !generation.is_current() {
        return Ok(CommitOutcome::StaleGeneration);
    }

    revalidate_named_ancestry(dir, None, None)?;
    let existing = stat_at_nofollow(dir.dir_fd(), versioned_name)?;
    if let Some(stat) = existing.filter(|stat| stat.kind != EntryKind::Directory) {
        return Err(BlocklistError::Containment(format!(
            "blocklist version {} is a {:?}, not a directory",
            dir.path().join(versioned_name).display(),
            stat.kind
        )));
    }
    match built_name {
        Some(built_name) => {
            if existing.is_some() {
                remove_tree_at(dir.dir_fd(), versioned_name)?;
            }
            rename_entry_at(dir.dir_fd(), built_name, versioned_name)?;
            sync_dir_fd(dir.dir_fd())?;
        }
        None if existing.is_none() => {
            return Err(BlocklistError::Config(format!(
                "blocklist version {} disappeared before publication",
                dir.path().join(versioned_name).display()
            )));
        }
        None => {}
    }
    publish_current_db_path_in(dir, base_name, versioned_name)?;
    save_metadata_reporting_in(downloader, dir, base_name, metadata, log_metadata_failure);
    Ok(CommitOutcome::Committed)
}

fn log_metadata_failure(db_path: &Path, error: &BlocklistError) {
    error!(
        "blocklist metadata persistence failed for {}: {}",
        db_path.display(),
        error
    );
}

fn save_metadata_reporting_in(
    downloader: &HttpDownloader,
    dir: &VerifiedDirChain,
    base_name: &OsStr,
    metadata: &FileMetadata,
    report: impl FnOnce(&Path, &BlocklistError),
) {
    if let Err(error) = downloader.save_metadata_in(dir, base_name, metadata) {
        report(&dir.path().join(base_name), &error);
    }
}

/// Writes `.info` of `base_name` atomically, and nothing else: no version is
/// removed, renamed or repointed. A failed write is logged and the commit
/// still counts, except `Containment`: the directory left the trusted tree,
/// which the caller must report instead of the outcome it was recording.
fn commit_metadata_in(
    generation: &Generation,
    downloader: &HttpDownloader,
    dir: &VerifiedDirChain,
    base_name: &OsStr,
    metadata: &FileMetadata,
) -> Result<CommitOutcome> {
    let _guard = commit_guard();
    if !generation.is_current() {
        return Ok(CommitOutcome::StaleGeneration);
    }
    match downloader.save_metadata_in(dir, base_name, metadata) {
        Ok(()) => {}
        Err(error @ BlocklistError::Containment(_)) => return Err(error),
        Err(error) => log_metadata_failure(&dir.path().join(base_name), &error),
    }
    Ok(CommitOutcome::Committed)
}

fn stale_generation_error(filename: &str, generation: &Generation) -> String {
    format!(
        "[{}] scheduler generation {} was replaced before publication; refresh discarded",
        filename, generation
    )
}

/// Download scratch name, scoped to the scheduler generation so a closure the
/// previous generation handed to the blocking pool cannot write into the bytes
/// a live attempt is hashing.
fn attempt_download_name(base_name: &OsStr, generation: &Generation) -> OsString {
    Path::new(base_name)
        .with_extension(format!("txt.{generation}.tmp"))
        .into_os_string()
}

/// Build scratch name for one attempt. Generation-scoped for the same reason as
/// `attempt_download_name`: two generations can be building the same digest.
fn attempt_build_name(versioned_name: &OsStr, generation: &Generation) -> OsString {
    Path::new(versioned_name)
        .with_extension(format!("{generation}.db.tmp"))
        .into_os_string()
}

fn invalid_not_modified_error(filename: &str) -> String {
    format!(
        "[{}] Got 304 but local DB is missing or invalid; refusing NotModified",
        filename
    )
}

/// Removes leftovers in the blocklists directory: versions no pointer names
/// that are older than the retention, and `.tmp`, `.old` and `.partial`
/// scratch entries. Nothing is opened or followed: pointers are read with the
/// bounded non-blocking reader, so a FIFO or symlink there never blocks and
/// keeps nothing alive. Each removal revalidates the directory by name, and
/// once it has left the trusted tree the cleanup stops.
fn cleanup_leftovers(dir: &VerifiedDirChain) {
    let names = match list_entries(dir.dir_fd()) {
        Ok(names) => names,
        Err(e) => {
            warn!(
                "blocklist cleanup skipped: cannot list {}: {}",
                dir.path().display(),
                e
            );
            return;
        }
    };
    let live_versioned_names = live_versioned_db_names(dir, &names);
    for name in &names {
        let outcome = cleanup_entry(dir, name, &live_versioned_names);
        match outcome {
            Ok(()) => {}
            Err(e @ BlocklistError::Containment(_)) => {
                warn!(
                    "blocklist cleanup stopped in {}: {}",
                    dir.path().display(),
                    e
                );
                return;
            }
            Err(e) => debug!(
                "failed to clean up blocklist leftover {}: {}",
                dir.path().join(name).display(),
                e
            ),
        }
    }
}

fn cleanup_entry(
    dir: &VerifiedDirChain,
    name: &OsStr,
    live_versioned_names: &HashSet<OsString>,
) -> Result<()> {
    let Some(stat) = stat_at_nofollow(dir.dir_fd(), name)? else {
        return Ok(());
    };
    let Some(name_str) = name.to_str() else {
        return Ok(());
    };
    if stat.kind == EntryKind::Directory
        && !live_versioned_names.contains(name)
        && is_versioned_db_dir_name(name_str)
        && older_than_retention(dir.dir_fd(), name)
    {
        return remove_entry_verified(dir, name);
    }
    let Some(ext) = Path::new(name).extension() else {
        return Ok(());
    };
    if ext == "old" {
        if let Some(live_name) = name_str.strip_suffix(".old") {
            if stat_at_nofollow(dir.dir_fd(), OsStr::new(live_name))?.is_none() {
                revalidate_named_ancestry(dir, None, None)?;
                return rename_entry_at(dir.dir_fd(), name, OsStr::new(live_name));
            }
        }
    }
    // `.partial` is the in-flight file of the streaming download in
    // `lmdb/http::download_with_cache`. A crash mid-stream leaves it behind,
    // and nothing else removes it.
    if ext == "tmp" || ext == "old" || ext == "partial" {
        return remove_entry_verified(dir, name);
    }
    Ok(())
}

fn older_than_retention(dir_fd: BorrowedFd<'_>, name: &OsStr) -> bool {
    let Ok(Some(modified)) = modified_at_nofollow(dir_fd, name) else {
        return false;
    };
    modified
        .elapsed()
        .is_ok_and(|age| age > STALE_VERSIONED_DB_RETENTION)
}

/// Version names the `.current` pointers of the base directories in `dir`
/// hold, as written. A pointer that cannot be read keeps nothing alive.
fn live_versioned_db_names(dir: &VerifiedDirChain, names: &[OsString]) -> HashSet<OsString> {
    let mut live = HashSet::new();
    for name in names {
        let is_dir = matches!(
            stat_at_nofollow(dir.dir_fd(), name),
            Ok(Some(stat)) if stat.kind == EntryKind::Directory
        );
        if !is_dir {
            continue;
        }
        let Ok(base) = dir.descend(Path::new(name), false) else {
            continue;
        };
        if let Ok(PointerRead::Pointer(pointer)) = read_pointer_bounded_nonblocking(base.dir_fd()) {
            if !pointer.is_empty() {
                live.insert(OsString::from(pointer));
            }
        }
    }
    live
}

fn is_versioned_db_dir_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".db") else {
        return false;
    };
    let Some((_base, digest)) = stem.rsplit_once('.') else {
        return false;
    };
    valid_content_digest(digest)
}

fn valid_content_digest(digest: &str) -> bool {
    matches!(digest.len(), 32 | 64) && digest.chars().all(|c| c.is_ascii_hexdigit())
}

#[derive(Debug)]
enum BuildOutcome {
    /// LMDB built and published through `db_path/.current`.
    Published(usize),
    /// Domain count is outside the accepted range and the candidate has not
    /// been seen before. Nothing was published. The previous version stays
    /// live until an identical second candidate confirms this one.
    SuspiciousHeld(usize),
    /// The scheduler generation that started this refresh is gone. Nothing was
    /// published and no metadata was written.
    StaleGeneration,
}

/// Everything one build attempt needs. Owned so the whole request can move into
/// `spawn_blocking`, which also has to run the commit. A closure that already
/// started cannot be cancelled, so the generation check and the writes it
/// authorizes must sit together at the end of the same closure.
///
/// Every name is a single component inside `dir`.
struct BuildRequest {
    dir: Arc<VerifiedDirChain>,
    /// Stable base directory, `name.db`.
    base_name: OsString,
    /// The downloaded list. Read only: the caller that downloaded it removes it.
    src_name: OsString,
    digest: String,
    source: String,
    cached_metadata: Option<FileMetadata>,
    etag: Option<String>,
    generation: Generation,
}

/// Build a fresh LMDB at a content-versioned path and publish that version via
/// `db_path/.current`. The stable `db_path` directory is deliberately not the
/// live LMDB env path: heed/LMDB refuses to reopen the same env path
/// while the previous snapshot is still mmap'ed, so versioned paths let a new
/// snapshot open before the old one drops.
///
/// The directory is revalidated by name before the first mutation, after
/// LMDB opened the scratch env (inside `open_for_write_in`), and before every
/// later removal or publication. When it fails, the build stops and removes
/// nothing, because the held descriptor may now point outside the tree.
fn build_database_from_file_with_guard(
    request: &BuildRequest,
    downloader: &HttpDownloader,
) -> Result<BuildOutcome> {
    let BuildRequest {
        dir,
        base_name,
        src_name,
        digest,
        source,
        cached_metadata,
        etag,
        generation,
    } = request;
    let old_domain_count = cached_metadata.as_ref().and_then(|m| m.domain_count);
    let confirm_suspicious = cached_metadata
        .as_ref()
        .is_some_and(|m| m.confirms_pending(digest));
    let parser = DomainListParser::new();

    let versioned_name = versioned_db_name(base_name, digest);
    let temp_name = attempt_build_name(&versioned_name, generation);
    remove_entry_verified(dir, &temp_name)?;

    let (db, temp_env) = BlocklistDb::open_for_write_in(dir, &temp_name)?;

    const BATCH_SIZE: usize = 10_000;
    let file = open_regular_file_at(dir.dir_fd(), src_name)?;
    let domain_count = parser.parse_reader_in_batches(
        std::io::BufReader::new(file),
        source,
        BATCH_SIZE,
        |chunk| {
            db.insert_batch(chunk)?;
            Ok(())
        },
    )?;
    drop(db);

    // The LMDB commits already synced the data pages, but the temp directory's
    // own entries for `data.mdb`/`lock.mdb` are not durable until the
    // directory itself is fsynced. Without this a crash right after the
    // `.current` pointer is published can leave a durable pointer to a version
    // whose child entries never reached disk, a broken pointer that blocks
    // startup. Must happen before the rename, not only on the parent after it.
    sync_temp_env_dir(&temp_env)?;

    #[cfg(test)]
    crate::lmdb::containment::test_hooks::fire("build:before_deferred_step");

    if domain_count == 0 {
        remove_entry_verified(dir, &temp_name)?;
        return Err(BlocklistError::Validation(format!(
            "[{}] blocklist contains zero accepted RPZ records; refusing publish",
            source
        )));
    }

    if !confirm_suspicious && suspicious_domain_count_change(old_domain_count, domain_count) {
        remove_entry_verified(dir, &temp_name)?;
        // Record the candidate only. The accepted ETag, digest and count stay
        // untouched so the published list keeps filtering and the next
        // conditional request still revalidates against it. That lets an
        // identical second candidate confirm and publish instead of being
        // rejected forever.
        let mut metadata = cached_metadata.clone().unwrap_or_default();
        metadata.pending_sha256 = Some(digest.clone());
        metadata.pending_domain_count = Some(domain_count);
        #[cfg(test)]
        crate::lmdb::containment::test_hooks::fire("build:before_metadata_commit");
        return Ok(
            match commit_metadata_in(generation, downloader, dir, base_name, &metadata)? {
                CommitOutcome::Committed => BuildOutcome::SuspiciousHeld(domain_count),
                CommitOutcome::StaleGeneration => BuildOutcome::StaleGeneration,
            },
        );
    }

    let metadata = FileMetadata {
        etag: etag.clone(),
        sha256: Some(digest.clone()),
        md5: None,
        domain_count: Some(domain_count),
        pending_sha256: None,
        pending_domain_count: None,
    };
    match commit_publication_in(
        generation,
        downloader,
        dir,
        base_name,
        Some(&temp_name),
        &versioned_name,
        &metadata,
    )? {
        CommitOutcome::Committed => Ok(BuildOutcome::Published(domain_count)),
        CommitOutcome::StaleGeneration => {
            remove_entry_verified(dir, &temp_name)?;
            Ok(BuildOutcome::StaleGeneration)
        }
    }
}

#[cfg(test)]
thread_local! {
    /// Fault-injection switch for `sync_temp_env_dir`, scoped to the calling
    /// test thread.
    static FAIL_TEMP_ENV_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn sync_temp_env_dir(temp_env: &VerifiedDirChain) -> Result<()> {
    #[cfg(test)]
    if FAIL_TEMP_ENV_SYNC.with(std::cell::Cell::get) {
        return Err(BlocklistError::from(std::io::Error::other(
            "injected temp env fsync failure",
        )));
    }
    sync_dir_fd(temp_env.dir_fd())
}

fn suspicious_domain_count_change(
    old_domain_count: Option<usize>,
    new_domain_count: usize,
) -> bool {
    let Some(old) = old_domain_count else {
        return false;
    };
    if old < SUSPICIOUS_COUNT_BASELINE {
        return false;
    }
    new_domain_count < old / SUSPICIOUS_COUNT_FACTOR
        || new_domain_count > old.saturating_mul(SUSPICIOUS_COUNT_FACTOR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lmdb::containment::test_support::{base_parent, versioned_db_path};
    use crate::lmdb::paths::current_db_matches_in;
    use crate::lmdb::DomainName;
    use tempfile::TempDir;

    // Path adapters over the descriptor-based functions. The parent of the
    // stable path is the trusted root, as in production.

    fn base_dir(db_path: &Path) -> (VerifiedDirChain, OsString) {
        base_parent(db_path)
    }

    fn current_db_matches(db_path: &Path, digest: &str) -> bool {
        let (dir, base_name) = base_dir(db_path);
        current_db_matches_in(&dir, &base_name, digest)
    }

    fn load_metadata(downloader: &HttpDownloader, db_path: &Path) -> Option<FileMetadata> {
        let (dir, base_name) = base_dir(db_path);
        downloader.load_metadata_in(&dir, &base_name)
    }

    fn save_metadata(
        downloader: &HttpDownloader,
        db_path: &Path,
        metadata: &FileMetadata,
    ) -> Result<()> {
        let (dir, base_name) = base_dir(db_path);
        downloader.save_metadata_in(&dir, &base_name, metadata)
    }

    fn save_metadata_reporting(
        downloader: &HttpDownloader,
        db_path: &Path,
        metadata: &FileMetadata,
        report: impl FnOnce(&Path, &BlocklistError),
    ) {
        let (dir, base_name) = base_dir(db_path);
        save_metadata_reporting_in(downloader, &dir, &base_name, metadata, report);
    }

    fn commit_publication(
        generation: &Generation,
        downloader: &HttpDownloader,
        db_path: &Path,
        built_path: Option<&Path>,
        versioned_path: &Path,
        metadata: &FileMetadata,
    ) -> Result<CommitOutcome> {
        let (dir, base_name) = base_dir(db_path);
        commit_publication_in(
            generation,
            downloader,
            &dir,
            &base_name,
            built_path.and_then(Path::file_name),
            versioned_path.file_name().unwrap(),
            metadata,
        )
    }

    fn commit_metadata(
        generation: &Generation,
        downloader: &HttpDownloader,
        db_path: &Path,
        metadata: &FileMetadata,
    ) -> CommitOutcome {
        let (dir, base_name) = base_dir(db_path);
        commit_metadata_in(generation, downloader, &dir, &base_name, metadata).unwrap()
    }

    fn attempt_build_path(versioned_path: &Path, generation: &Generation) -> PathBuf {
        versioned_path.with_file_name(attempt_build_name(
            versioned_path.file_name().unwrap(),
            generation,
        ))
    }

    #[test]
    fn metadata_failure_is_reported_without_reverting_publication() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("base.db");
        std::fs::create_dir_all(base.join(".info.tmp")).unwrap();
        let downloader = test_downloader();
        let metadata = FileMetadata::default();
        let mut reported = false;
        save_metadata_reporting(&downloader, &base, &metadata, |path, error| {
            assert_eq!(path, base);
            assert!(!error.to_string().is_empty());
            reported = true;
        });
        assert!(reported, "metadata persistence failure must be observable");
        let versioned = versioned_db_path(&base, &"a".repeat(64));
        drop(crate::lmdb::containment::test_support::create_env(&versioned).unwrap());
        let generation = Generation::for_test();
        assert!(matches!(
            commit_publication(&generation, &downloader, &base, None, &versioned, &metadata)
                .unwrap(),
            CommitOutcome::Committed
        ));
        let (dir, base_name) = base_dir(&base);
        assert_eq!(
            crate::lmdb::paths::resolve_current_db_path_strict(&dir, &base_name).unwrap(),
            versioned
        );
        assert!(matches!(
            commit_metadata(&generation, &downloader, &base, &metadata),
            CommitOutcome::Committed
        ));
    }

    /// Every list file of every level, selected or not, once each, in
    /// catalog order, with the stable path of its database.
    #[test]
    fn refresh_plans_each_list_file_of_the_catalog_once() {
        let base = Path::new("/base");
        let planned: Vec<(String, String, String, PathBuf)> = planned_downloads(base)
            .into_iter()
            .map(|(filename, url, db_path)| (filename, url.primary, url.backup, db_path))
            .collect();
        let expected: Vec<(&str, &str)> = vec![
            ("ads_tracking", "light"),
            ("ads_tracking", "multi"),
            ("ads_tracking", "pro"),
            ("ads_tracking", "pro.plus"),
            ("ads_tracking", "ultimate"),
            ("malware_security", "fake"),
            ("malware_security", "tif.mini"),
            ("malware_security", "tif.medium"),
            ("malware_security", "tif-1"),
            ("malware_security", "tif-2"),
            ("adult", "nsfw"),
            ("gambling", "gambling.mini"),
            ("gambling", "gambling.medium"),
            ("gambling", "gambling"),
            ("social", "social"),
            ("misc", "popupads"),
            ("misc", "urlshortener"),
            ("misc", "doh"),
        ];
        let expected: Vec<(String, String, String, PathBuf)> = expected
            .into_iter()
            .map(|(identifier, file)| {
                (
                    file.to_owned(),
                    format!(
                        "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/rpz/{file}.txt"
                    ),
                    format!("https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/rpz/{file}.txt"),
                    base.join(format!("{identifier}_{file}.db")),
                )
            })
            .collect();
        assert_eq!(planned, expected);
    }

    fn test_downloader() -> Arc<HttpDownloader> {
        Arc::new(HttpDownloader::new().unwrap())
    }

    /// Tests own their generation instead of reading the scheduler's live one:
    /// unrelated tests call `dns_shutdown`, which retires whatever generation is
    /// live and would otherwise make an unrelated publication fail.
    fn build_request(
        src: &Path,
        db_path: &Path,
        digest: &str,
        source: &str,
        old_domain_count: Option<usize>,
    ) -> BuildRequest {
        assert_eq!(
            src.parent(),
            db_path.parent(),
            "the build reads its source by name"
        );
        let (dir, base_name) = base_dir(db_path);
        BuildRequest {
            dir: Arc::new(dir),
            base_name,
            src_name: src.file_name().unwrap().to_os_string(),
            digest: digest.to_string(),
            source: source.to_string(),
            cached_metadata: old_domain_count.map(|count| FileMetadata {
                domain_count: Some(count),
                ..FileMetadata::default()
            }),
            etag: None,
            generation: Generation::for_test(),
        }
    }

    fn build_and_publish(
        src: &Path,
        db_path: &Path,
        digest: &str,
        source: &str,
        old_domain_count: Option<usize>,
    ) -> usize {
        let request = build_request(src, db_path, digest, source, old_domain_count);
        match build_database_from_file_with_guard(&request, &test_downloader()).unwrap() {
            BuildOutcome::Published(count) => count,
            other => panic!("expected a published build, got {other:?}"),
        }
    }

    fn write_rpz_file(path: &Path, domains: usize) {
        let mut content = String::new();
        for i in 0..domains {
            content.push_str(&format!("d{}.example CNAME .\n", i));
        }
        std::fs::write(path, content).unwrap();
    }

    fn download_task(base: &Path) -> DownloadTask {
        DownloadTask {
            filename: "multi".into(),
            url_info: BlocklistUrl {
                primary: "https://example.invalid/a.txt".into(),
                backup: "https://example.invalid/b.txt".into(),
            },
            db_path: base.to_path_buf(),
            dir: Arc::new(base_dir(base).0),
        }
    }

    #[test]
    fn build_database_from_file_publishes_versioned_db() {
        let temp = TempDir::new().unwrap();
        let source = temp.path().join("domains.txt");
        let base = temp.path().join("ads_tracking_multi.db");
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::fs::write(&source, "example.com CNAME .\nads.example.org CNAME .\n").unwrap();

        let domain_count = build_and_publish(&source, &base, digest, "test", None);

        let versioned = versioned_db_path(&base, digest);
        assert!(versioned.exists());
        assert!(current_db_matches(&base, digest));
        assert_eq!(domain_count, 2);

        let db = BlocklistDb::open(&versioned).unwrap();
        assert_eq!(
            db.check_with_parents(&DomainName::new("example.com").unwrap())
                .unwrap(),
            Some("example.com".to_string())
        );
    }

    #[test]
    fn build_database_rejects_zero_rpz_records_without_previous_count() {
        let temp = TempDir::new().unwrap();
        let source = temp.path().join("tif.txt");
        let base = temp.path().join("malware_security_tif.db");
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        std::fs::write(
            &source,
            "This list was split into tif-1.txt and tif-2.txt\n",
        )
        .unwrap();

        let request = build_request(&source, &base, digest, "tif", None);
        let error = build_database_from_file_with_guard(&request, &test_downloader()).unwrap_err();

        let message = error.to_string();
        assert!(message.contains("tif"));
        assert!(message.contains("zero"));
        assert!(message.contains("RPZ"));
        assert!(!base.join(".current").exists());
        let versioned = versioned_db_path(&base, digest);
        assert!(!versioned.exists());
        assert!(!attempt_build_path(&versioned, &request.generation).exists());
    }

    #[test]
    fn build_database_rejects_zero_rpz_records_and_preserves_previous_database() {
        let temp = TempDir::new().unwrap();
        let previous_source = temp.path().join("previous-tif.txt");
        let zero_source = temp.path().join("tif.txt");
        let base = temp.path().join("malware_security_tif.db");
        let old_digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let new_digest = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        std::fs::write(
            &previous_source,
            "example.com CNAME .\nexample.org CNAME .\n",
        )
        .unwrap();
        std::fs::write(
            &zero_source,
            "This list was split into tif-1.txt and tif-2.txt\n",
        )
        .unwrap();

        let previous_count = build_and_publish(&previous_source, &base, old_digest, "tif", None);
        let request = build_request(&zero_source, &base, new_digest, "tif", Some(previous_count));
        let error = build_database_from_file_with_guard(&request, &test_downloader()).unwrap_err();

        assert!(error.to_string().contains("zero"));
        assert_eq!(previous_count, 2);
        assert!(current_db_matches(&base, old_digest));
        assert!(versioned_db_path(&base, old_digest).exists());
        let versioned = versioned_db_path(&base, new_digest);
        assert!(!versioned.exists());
        assert!(!attempt_build_path(&versioned, &request.generation).exists());
    }

    #[tokio::test]
    async fn identical_suspicious_candidate_is_accepted_on_second_refresh() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        let old_digest = "1111111111111111111111111111111111111111111111111111111111111111";
        let new_digest = "2222222222222222222222222222222222222222222222222222222222222222";

        let previous_source = temp.path().join("previous.txt");
        write_rpz_file(&previous_source, 2_000);
        let accepted_count = build_and_publish(&previous_source, &base, old_digest, "test", None);

        let downloader = test_downloader();
        let accepted_metadata = FileMetadata {
            etag: Some("accepted-etag".into()),
            sha256: Some(old_digest.into()),
            md5: None,
            domain_count: Some(accepted_count),
            pending_sha256: None,
            pending_domain_count: None,
        };
        save_metadata(&downloader, &base, &accepted_metadata).unwrap();

        let candidate_source = base.with_extension("txt.tmp");
        write_rpz_file(&candidate_source, 30);
        let task = download_task(&base);
        let generation = Generation::for_test();

        let first = publish_or_build_changed_database(
            &downloader,
            &task,
            &candidate_source,
            Some(&accepted_metadata),
            new_digest,
            Some("candidate-etag".into()),
            &generation,
        )
        .await;

        assert!(first.is_err(), "first suspicious candidate must be held");
        assert!(current_db_matches(&base, old_digest));
        let after_first = load_metadata(&downloader, &base).unwrap();
        assert_eq!(after_first.etag.as_deref(), Some("accepted-etag"));
        assert_eq!(after_first.sha256.as_deref(), Some(old_digest));
        assert_eq!(after_first.domain_count, Some(accepted_count));
        assert_eq!(after_first.pending_sha256.as_deref(), Some(new_digest));
        assert_eq!(after_first.pending_domain_count, Some(30));

        let second = publish_or_build_changed_database(
            &downloader,
            &task,
            &candidate_source,
            Some(&after_first),
            new_digest,
            Some("candidate-etag".into()),
            &generation,
        )
        .await;

        assert!(
            second.is_ok(),
            "identical second candidate must publish: {second:?}"
        );
        assert!(current_db_matches(&base, new_digest));
        let after_second = load_metadata(&downloader, &base).unwrap();
        assert_eq!(after_second.etag.as_deref(), Some("candidate-etag"));
        assert_eq!(after_second.sha256.as_deref(), Some(new_digest));
        assert_eq!(after_second.domain_count, Some(30));
        assert_eq!(after_second.pending_sha256, None);
        assert_eq!(after_second.pending_domain_count, None);
    }

    #[test]
    fn build_syncs_temp_env_before_publication() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        let old_digest = "1111111111111111111111111111111111111111111111111111111111111111";
        let new_digest = "2222222222222222222222222222222222222222222222222222222222222222";
        let previous_source = temp.path().join("previous.txt");
        let next_source = temp.path().join("next.txt");
        write_rpz_file(&previous_source, 4);
        write_rpz_file(&next_source, 6);

        build_and_publish(&previous_source, &base, old_digest, "test", None);

        let request = build_request(&next_source, &base, new_digest, "test", Some(4));
        FAIL_TEMP_ENV_SYNC.with(|flag| flag.set(true));
        let error = build_database_from_file_with_guard(&request, &test_downloader()).unwrap_err();
        FAIL_TEMP_ENV_SYNC.with(|flag| flag.set(false));

        assert!(error.to_string().contains("injected temp env fsync"));
        assert!(
            current_db_matches(&base, old_digest),
            "a failed temp fsync must leave the published pointer untouched"
        );
        assert!(
            !versioned_db_path(&base, new_digest).exists(),
            "the temp directory must be fsynced before it is renamed into place"
        );
    }

    /// `JoinHandle::abort` cannot cancel a `spawn_blocking` closure that has
    /// already started, so a closure from the generation before a restart can
    /// finish long after the new generation published newer data. It must not
    /// move `.current` back, and it must not leave its own digest in `.info`
    /// either. A newer digest paired with the older pointer would let the next
    /// refresh accept the regressed pointer as up to date.
    #[tokio::test]
    async fn stale_generation_closure_cannot_publish_after_restart() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        let stale_digest = "1111111111111111111111111111111111111111111111111111111111111111";
        let live_digest = "2222222222222222222222222222222222222222222222222222222222222222";
        let stale_source = temp.path().join("stale.txt");
        let live_source = temp.path().join("live.txt");
        write_rpz_file(&stale_source, 4);
        write_rpz_file(&live_source, 6);

        let downloader = test_downloader();
        let task = download_task(&base);

        // The refresh the previous scheduler generation started. `stop()`
        // retires that generation exactly like this.
        let stale_generation = Generation::for_test();
        stale_generation.retire();
        let live_generation = Generation::for_test();

        publish_or_build_changed_database(
            &downloader,
            &task,
            &live_source,
            None,
            live_digest,
            Some("live-etag".into()),
            &live_generation,
        )
        .await
        .expect("the live generation must publish");
        assert!(current_db_matches(&base, live_digest));

        let stale = publish_or_build_changed_database(
            &downloader,
            &task,
            &stale_source,
            None,
            stale_digest,
            Some("stale-etag".into()),
            &stale_generation,
        )
        .await;

        assert!(stale.is_err(), "a stale generation must not report success");
        assert!(
            current_db_matches(&base, live_digest),
            "a stale generation must not move the published pointer"
        );
        assert!(!versioned_db_path(&base, stale_digest).exists());
        let metadata = load_metadata(&downloader, &base).unwrap();
        assert_eq!(metadata.sha256.as_deref(), Some(live_digest));
        assert_eq!(metadata.etag.as_deref(), Some("live-etag"));
        assert_eq!(metadata.domain_count, Some(6));
    }

    /// The same guard has to cover the branch that re-publishes an already
    /// built version: it writes `.current` and `.info` without rebuilding.
    #[tokio::test]
    async fn stale_generation_cannot_republish_existing_version() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        let stale_digest = "3333333333333333333333333333333333333333333333333333333333333333";
        let live_digest = "4444444444444444444444444444444444444444444444444444444444444444";
        let stale_source = temp.path().join("stale.txt");
        let live_source = temp.path().join("live.txt");
        write_rpz_file(&stale_source, 4);
        write_rpz_file(&live_source, 6);

        // Both versions already exist on disk. The stale refresh only has to
        // repoint `.current` at its own.
        build_and_publish(&stale_source, &base, stale_digest, "test", None);
        build_and_publish(&live_source, &base, live_digest, "test", None);

        let downloader = test_downloader();
        let task = download_task(&base);
        let stale_generation = Generation::for_test();
        stale_generation.retire();

        let stale = publish_or_build_changed_database(
            &downloader,
            &task,
            &stale_source,
            None,
            stale_digest,
            Some("stale-etag".into()),
            &stale_generation,
        )
        .await;

        assert!(stale.is_err(), "a stale generation must not report success");
        assert!(
            current_db_matches(&base, live_digest),
            "a stale generation must not repoint an existing version"
        );
        let metadata = load_metadata(&downloader, &base).unwrap();
        assert_eq!(metadata.sha256.as_deref(), Some(live_digest));
    }

    #[test]
    fn versioned_db_name_requires_digest_sibling_shape() {
        assert!(is_versioned_db_dir_name(
            "ads_tracking_multi.d41d8cd98f00b204e9800998ecf8427e.db"
        ));
        assert!(is_versioned_db_dir_name(
            "ads_tracking_multi.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.db"
        ));
        assert!(!is_versioned_db_dir_name("ads_tracking_multi.db"));
        assert!(!is_versioned_db_dir_name(
            "ads_tracking_multi.not-digest.db"
        ));
        assert!(!is_versioned_db_dir_name(
            "ads_tracking_multi.d41d8cd98f00b204e9800998ecf8427e.txt"
        ));
    }

    #[test]
    fn suspicious_domain_count_change_rejects_extreme_delta() {
        assert!(suspicious_domain_count_change(Some(10_000), 0));
        assert!(suspicious_domain_count_change(Some(10_000), 999));
        assert!(suspicious_domain_count_change(Some(10_000), 100_001));
        assert!(!suspicious_domain_count_change(Some(10_000), 1_000));
        assert!(!suspicious_domain_count_change(Some(10_000), 100_000));
        assert!(!suspicious_domain_count_change(None, 0));
        assert!(!suspicious_domain_count_change(Some(999), 0));
    }

    #[test]
    fn invalid_not_modified_error_is_operator_actionable() {
        let err = invalid_not_modified_error("ads");

        assert!(err.contains("ads"));
        assert!(err.contains("304"));
        assert!(err.contains("local DB"));
        assert!(err.contains("refusing"));
    }

    /// One-shot HTTP/1.1 origin: answers the first request with `response`.
    /// Awaiting the handle yields the lowercased request head it received.
    async fn serve_once(response: Vec<u8>) -> (String, tokio::task::JoinHandle<String>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/multi.txt", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                assert!(n > 0, "client closed before sending the request head");
                head.extend_from_slice(&buf[..n]);
            }
            stream.write_all(&response).await.unwrap();
            stream.shutdown().await.unwrap();
            String::from_utf8(head).unwrap().to_ascii_lowercase()
        });
        (url, server)
    }

    async fn request_head(server: tokio::task::JoinHandle<String>) -> String {
        tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("origin never received a request")
            .unwrap()
    }

    /// Runs one refresh of `base` against a one-shot origin answering with
    /// `response`, returning the report and the request head.
    async fn refresh_against(base: &Path, response: Vec<u8>) -> (UpdateReport, String) {
        let (url, server) = serve_once(response).await;
        // A port that was just released, so a failing primary surfaces as an
        // error instead of reaching an unrelated local listener.
        let backup = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("http://{}/multi.txt", listener.local_addr().unwrap())
        };
        let task = DownloadTask {
            filename: "multi".into(),
            url_info: BlocklistUrl {
                primary: url,
                backup,
            },
            db_path: base.to_path_buf(),
            dir: Arc::new(base_dir(base).0),
        };
        let report = process_task(test_downloader(), task, Generation::for_test()).await;
        (report, request_head(server).await)
    }

    fn not_modified_response(etag: &str) -> Vec<u8> {
        format!("HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nConnection: close\r\n\r\n")
            .into_bytes()
    }

    fn gzip_response(body: &[u8], etag: &str) -> Vec<u8> {
        use std::io::Write;

        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(body).unwrap();
        let gzipped = encoder.finish().unwrap();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nETag: {etag}\r\nConnection: close\r\n\r\n",
            gzipped.len()
        )
        .into_bytes();
        response.extend_from_slice(&gzipped);
        response
    }

    fn rpz_body(domains: usize) -> Vec<u8> {
        (0..domains)
            .map(|i| format!("d{i}.example CNAME .\n"))
            .collect::<String>()
            .into_bytes()
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        ring::digest::digest(&ring::digest::SHA256, bytes)
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// Publishes `body` as the live version of `base` with `etag` recorded.
    fn publish_with_etag(temp: &TempDir, base: &Path, body: &[u8], etag: &str) -> String {
        let source = temp.path().join("published.txt");
        std::fs::write(&source, body).unwrap();
        let digest = sha256_hex(body);
        let domain_count = build_and_publish(&source, base, &digest, "multi", None);
        save_metadata(
            &test_downloader(),
            base,
            &FileMetadata {
                etag: Some(etag.into()),
                sha256: Some(digest.clone()),
                domain_count: Some(domain_count),
                ..FileMetadata::default()
            },
        )
        .unwrap();
        digest
    }

    fn if_none_match(head: &str) -> Option<&str> {
        head.lines()
            .find_map(|line| line.strip_prefix("if-none-match: "))
    }

    /// "Update Now", first enable and category changes all go through the
    /// same refresh. A valid local database must be revalidated, not
    /// re-downloaded: every category toggle used to fetch all 18 lists.
    #[tokio::test]
    async fn refresh_revalidates_valid_local_db_with_stored_etag() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        let digest = publish_with_etag(&temp, &base, &rpz_body(2), "W/\"v1\"");

        let (report, head) = refresh_against(&base, not_modified_response("W/\"v1\"")).await;

        assert_eq!(if_none_match(&head), Some("w/\"v1\""), "{head}");
        assert_eq!(report.error, None);
        assert!(!report.changed);
        assert!(current_db_matches(&base, &digest));
    }

    /// A stale `.info` without its database must not send its validator: a
    /// 304 would point at nothing.
    #[tokio::test]
    async fn refresh_downloads_gzip_body_unconditionally_when_local_db_missing() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        save_metadata(
            &test_downloader(),
            &base,
            &FileMetadata {
                etag: Some("W/\"stale\"".into()),
                sha256: Some(sha256_hex(b"gone")),
                domain_count: Some(2),
                ..FileMetadata::default()
            },
        )
        .unwrap();
        let body = rpz_body(2);

        let (report, head) = refresh_against(&base, gzip_response(&body, "W/\"v2\"")).await;

        assert_eq!(if_none_match(&head), None, "{head}");
        assert!(
            head.lines()
                .any(|line| line.starts_with("accept-encoding:") && line.contains("gzip")),
            "{head}"
        );
        assert_eq!(report.error, None);
        assert!(report.changed);
        assert!(current_db_matches(&base, &sha256_hex(&body)));
        let metadata = load_metadata(&test_downloader(), &base).unwrap();
        assert_eq!(metadata.etag.as_deref(), Some("W/\"v2\""));
        assert_eq!(metadata.domain_count, Some(2));
    }

    /// The first gzip request after upgrading carries the identity ETag, which
    /// the CDN does not match. The digest covers the decoded body, so the
    /// unchanged list is not rebuilt and only the validator moves.
    #[tokio::test]
    async fn gzip_upgrade_with_unchanged_content_only_refreshes_the_etag() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        let body = rpz_body(2);
        let digest = publish_with_etag(&temp, &base, &body, "\"identity\"");

        let (report, head) = refresh_against(&base, gzip_response(&body, "W/\"gzip\"")).await;

        assert_eq!(if_none_match(&head), Some("\"identity\""), "{head}");
        assert_eq!(report.error, None);
        assert!(!report.changed);
        assert!(current_db_matches(&base, &digest));
        let metadata = load_metadata(&test_downloader(), &base).unwrap();
        assert_eq!(metadata.etag.as_deref(), Some("W/\"gzip\""));
        assert_eq!(metadata.domain_count, Some(2));
    }

    /// Two-strike acceptance needs two consecutive identical candidates. A 304
    /// in between means upstream went back to the published list, so the held
    /// candidate must start over when it reappears.
    #[tokio::test]
    async fn not_modified_between_suspicious_candidates_resets_the_hold() {
        let temp = TempDir::new().unwrap();
        let base = temp.path().join("ads_tracking_multi.db");
        let published = publish_with_etag(
            &temp,
            &base,
            &rpz_body(SUSPICIOUS_COUNT_BASELINE),
            "W/\"a\"",
        );
        let candidate = rpz_body(SUSPICIOUS_COUNT_BASELINE / SUSPICIOUS_COUNT_FACTOR - 1);

        let (held, _) = refresh_against(&base, gzip_response(&candidate, "W/\"b\"")).await;
        assert!(held.error.as_deref().unwrap().contains("suspicious"));
        let metadata = load_metadata(&test_downloader(), &base).unwrap();
        assert_eq!(metadata.pending_sha256, Some(sha256_hex(&candidate)));

        let (reverted, head) = refresh_against(&base, not_modified_response("W/\"a\"")).await;
        assert_eq!(if_none_match(&head), Some("w/\"a\""), "{head}");
        assert_eq!(reverted.error, None);
        let metadata = load_metadata(&test_downloader(), &base).unwrap();
        assert_eq!(metadata.pending_sha256, None);
        assert_eq!(metadata.pending_domain_count, None);
        assert_eq!(metadata.etag.as_deref(), Some("W/\"a\""));

        let (held_again, _) = refresh_against(&base, gzip_response(&candidate, "W/\"b\"")).await;
        assert!(held_again.error.as_deref().unwrap().contains("suspicious"));
        assert!(!held_again.changed);
        assert!(current_db_matches(&base, &published));
    }

    #[tokio::test]
    async fn refresh_all_reports_output_dir_create_failure() {
        let temp = TempDir::new().unwrap();
        let blocker = temp.path().join("not-a-dir");
        std::fs::write(&blocker, "file blocks create_dir_all").unwrap();

        let reports = refresh_all(&blocker.join("child"), &Generation::for_test()).await;

        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].filename, "<scheduler>");
        assert!(reports[0].error.as_deref().unwrap().contains("create"));
    }

    // Containment of the publish and download side

    use crate::lmdb::containment::test_hooks;
    use crate::lmdb::containment::test_support::{
        file_id, is_containment, mkfifo, within_two_seconds,
    };
    use std::os::unix::fs::symlink;

    const DIGEST_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// `temp/blocklists`, so `temp` itself lies outside the trusted tree.
    fn blocklists(temp: &TempDir) -> PathBuf {
        let dir = temp.path().join("blocklists");
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Identity of a published env: its directory and its data file.
    fn env_identity(
        versioned: &Path,
    ) -> (
        crate::lmdb::containment::FileId,
        crate::lmdb::containment::FileId,
    ) {
        (file_id(versioned), file_id(&versioned.join("data.mdb")))
    }

    #[test]
    fn build_moved_out_of_the_root_before_start_deletes_nothing() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let base = dir.join("ads_tracking_multi.db");
        let source = dir.join("domains.txt");
        write_rpz_file(&source, 3);
        let request = build_request(&source, &base, DIGEST_A, "test", None);
        let stale_build =
            attempt_build_path(&versioned_db_path(&base, DIGEST_A), &request.generation);
        std::fs::create_dir(&stale_build).unwrap();
        std::fs::write(stale_build.join("sentinel"), b"keep").unwrap();
        let moved = temp.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();

        let result = build_database_from_file_with_guard(&request, &test_downloader());

        assert!(is_containment(&result), "{:?}", result.err());
        let moved_build = moved.join(stale_build.file_name().unwrap());
        assert_eq!(
            std::fs::read(moved_build.join("sentinel")).unwrap(),
            b"keep"
        );
        assert!(moved.join("domains.txt").exists());
    }

    #[test]
    fn build_moved_out_of_the_root_before_deferred_cleanup_deletes_nothing() {
        for domains in [0, 3] {
            let temp = TempDir::new().unwrap();
            let dir = blocklists(&temp);
            let base = dir.join("ads_tracking_multi.db");
            let source = dir.join("domains.txt");
            write_rpz_file(&source, domains);
            let request = build_request(&source, &base, DIGEST_A, "test", None);
            let moved = temp.path().join("moved");
            let (swap_dir, swap_moved) = (dir.clone(), moved.clone());
            test_hooks::arm("build:before_deferred_step", move || {
                std::fs::rename(&swap_dir, &swap_moved).unwrap();
            });

            let result = build_database_from_file_with_guard(&request, &test_downloader());

            assert!(is_containment(&result), "{domains}: {:?}", result.err());
            let temp_build = attempt_build_path(
                &versioned_db_path(&moved.join("ads_tracking_multi.db"), DIGEST_A),
                &request.generation,
            );
            assert!(temp_build.join("data.mdb").exists(), "{domains}");
            assert!(!versioned_db_path(&moved.join("ads_tracking_multi.db"), DIGEST_A).exists());
            assert!(!moved.join("ads_tracking_multi.db/.current").exists());
            assert!(moved.join("domains.txt").exists());
        }
    }

    #[test]
    fn build_never_removes_its_source() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let base = dir.join("ads_tracking_multi.db");
        let source = dir.join("domains.txt");

        write_rpz_file(&source, 3);
        build_and_publish(&source, &base, DIGEST_A, "test", None);
        assert!(source.exists());

        write_rpz_file(&source, 0);
        let request = build_request(&source, &base, DIGEST_B, "test", Some(3));
        assert!(build_database_from_file_with_guard(&request, &test_downloader()).is_err());
        assert!(source.exists());
    }

    #[test]
    fn build_refuses_a_symlinked_source_without_reading_it() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let base = dir.join("ads_tracking_multi.db");
        let external = temp.path().join("external.txt");
        write_rpz_file(&external, 3);
        let source = dir.join("domains.txt");
        symlink(&external, &source).unwrap();

        let request = build_request(&source, &base, DIGEST_A, "test", None);
        let result = build_database_from_file_with_guard(&request, &test_downloader());

        assert!(is_containment(&result), "{:?}", result.err());
        assert!(!base.join(".current").exists());
    }

    /// An unchanged HTTP 200 only rewrites `.info`, and reusing an existing
    /// version only repoints `.current`. Neither removes, renames or rebuilds
    /// the env the resolver has mapped.
    #[tokio::test]
    async fn unchanged_download_and_digest_reuse_leave_the_published_env_intact() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path();
        let base = dir.join("ads_tracking_multi.db");
        let body = rpz_body(2);
        let digest = publish_with_etag(&temp, &base, &body, "\"v1\"");
        let live = versioned_db_path(&base, &digest);
        let live_identity = env_identity(&live);

        let (report, _) = refresh_against(&base, gzip_response(&body, "W/\"v2\"")).await;
        assert_eq!(report.error, None);
        assert!(!report.changed);
        assert_eq!(env_identity(&live), live_identity);
        assert!(current_db_matches(&base, &digest));

        let other_source = dir.join("other.txt");
        write_rpz_file(&other_source, 4);
        build_and_publish(&other_source, &base, DIGEST_B, "test", None);
        let other_identity = env_identity(&versioned_db_path(&base, DIGEST_B));

        let downloader = test_downloader();
        let reused = publish_or_build_changed_database(
            &downloader,
            &download_task(&base),
            &dir.join("unused.txt"),
            None,
            &digest,
            Some("\"v1\"".into()),
            &Generation::for_test(),
        )
        .await;

        assert_eq!(reused, Ok(()));
        assert!(current_db_matches(&base, &digest));
        assert_eq!(env_identity(&live), live_identity);
        assert_eq!(
            env_identity(&versioned_db_path(&base, DIGEST_B)),
            other_identity
        );
    }

    #[tokio::test]
    async fn a_symlinked_version_is_neither_reused_nor_replaced() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let base = dir.join("ads_tracking_multi.db");
        let previous = dir.join("previous.txt");
        write_rpz_file(&previous, 3);
        build_and_publish(&previous, &base, DIGEST_A, "test", None);
        let external = temp.path().join("external.db");
        drop(crate::lmdb::containment::test_support::create_env(&external).unwrap());
        let external_identity = env_identity(&external);
        symlink(&external, versioned_db_path(&base, DIGEST_B)).unwrap();
        let candidate = dir.join("candidate.txt");
        write_rpz_file(&candidate, 4);

        let reused = publish_or_build_changed_database(
            &test_downloader(),
            &download_task(&base),
            &candidate,
            None,
            DIGEST_B,
            None,
            &Generation::for_test(),
        )
        .await;
        assert!(reused.is_err());

        let (dir_chain, base_name) = base_dir(&base);
        let built = BlocklistDb::open_for_write_in(&dir_chain, OsStr::new("built.tmp"));
        drop(built.unwrap());
        let replaced = commit_publication_in(
            &Generation::for_test(),
            &test_downloader(),
            &dir_chain,
            &base_name,
            Some(OsStr::new("built.tmp")),
            versioned_db_path(&base, DIGEST_B).file_name().unwrap(),
            &FileMetadata::default(),
        );
        assert!(is_containment(&replaced), "{replaced:?}");

        assert!(current_db_matches(&base, DIGEST_A));
        assert_eq!(env_identity(&external), external_identity);
        assert!(
            std::fs::symlink_metadata(versioned_db_path(&base, DIGEST_B))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn cleanup_never_blocks_on_fifos_and_never_follows_symlinks() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::fs::create_dir(dir.join("ads_tracking_multi.db")).unwrap();
        mkfifo(&dir.join("ads_tracking_multi.db/.current"));
        mkfifo(&dir.join("ads_tracking_multi.txt.1.tmp"));
        symlink(&victim, dir.join("ads_tracking_multi.txt.1.partial")).unwrap();
        symlink(&victim, dir.join("misc_pro.db.old")).unwrap();
        std::fs::write(dir.join("misc_pro.db"), b"live").unwrap();

        let root = open_trusted_blocklists_root(&dir, false).unwrap();
        within_two_seconds(move || cleanup_leftovers(&root));

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert!(std::fs::symlink_metadata(dir.join("ads_tracking_multi.txt.1.tmp")).is_err());
        assert!(std::fs::symlink_metadata(dir.join("ads_tracking_multi.txt.1.partial")).is_err());
        assert!(std::fs::symlink_metadata(dir.join("misc_pro.db.old")).is_err());
        assert_eq!(std::fs::read(dir.join("misc_pro.db")).unwrap(), b"live");
        assert!(std::fs::symlink_metadata(dir.join("ads_tracking_multi.db/.current")).is_ok());
    }

    #[test]
    fn cleanup_deletes_nothing_once_the_directory_left_the_tree() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        std::fs::write(dir.join("ads_tracking_multi.txt.1.tmp"), b"x").unwrap();
        std::fs::write(dir.join("ads_tracking_multi.txt.1.partial"), b"x").unwrap();
        let root = open_trusted_blocklists_root(&dir, false).unwrap();
        let moved = temp.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();

        cleanup_leftovers(&root);

        assert!(moved.join("ads_tracking_multi.txt.1.tmp").exists());
        assert!(moved.join("ads_tracking_multi.txt.1.partial").exists());
    }

    #[test]
    fn metadata_commit_creates_nothing_once_the_directory_left_the_tree() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let root = open_trusted_blocklists_root(&dir, false).unwrap();
        let moved = temp.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();

        let result = commit_metadata_in(
            &Generation::for_test(),
            &test_downloader(),
            &root,
            OsStr::new("ads_tracking_multi.db"),
            &FileMetadata::default(),
        );

        assert!(is_containment(&result), "{:?}", result.err());
        assert_eq!(std::fs::read_dir(&moved).unwrap().count(), 0);
    }

    #[test]
    fn suspicious_hold_reports_containment_and_creates_nothing_once_the_directory_left_the_tree() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let base = dir.join("ads_tracking_multi.db");
        let source = dir.join("domains.txt");
        write_rpz_file(&source, 30);
        let request = build_request(&source, &base, DIGEST_A, "test", Some(2_000));
        let moved = temp.path().join("moved");
        let (swap_dir, swap_moved) = (dir.clone(), moved.clone());
        test_hooks::arm("build:before_metadata_commit", move || {
            std::fs::rename(&swap_dir, &swap_moved).unwrap();
        });

        let result = build_database_from_file_with_guard(&request, &test_downloader());

        assert!(is_containment(&result), "{:?}", result);
        assert!(!moved.join("ads_tracking_multi.db").exists());
    }

    #[tokio::test]
    async fn refresh_all_refuses_a_symlinked_blocklists_root() {
        let temp = TempDir::new().unwrap();
        let external = temp.path().join("external");
        std::fs::create_dir(&external).unwrap();
        std::fs::write(external.join("stale.tmp"), b"keep").unwrap();
        let dir = temp.path().join("blocklists");
        symlink(&external, &dir).unwrap();

        let reports = refresh_all(&dir, &Generation::for_test()).await;

        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].filename, "<scheduler>");
        assert!(reports[0].error.as_deref().unwrap().contains("Containment"));
        assert_eq!(std::fs::read(external.join("stale.tmp")).unwrap(), b"keep");
    }

    /// The download streams through `<temp>.partial`. One planted as a
    /// symlink is removed as an entry, never opened through.
    #[tokio::test]
    async fn download_leaves_the_target_of_a_planted_partial_symlink_untouched() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        symlink(&victim, dir.join("list.txt.1.partial")).unwrap();
        let body = rpz_body(2);
        let (url, server) = serve_once(gzip_response(&body, "W/\"v\"")).await;
        let root = open_trusted_blocklists_root(&dir, false).unwrap();

        let result = test_downloader()
            .download_with_cache(
                &url,
                &root,
                OsStr::new("list.db"),
                OsStr::new("list.txt.1.tmp"),
                true,
            )
            .await
            .unwrap();
        request_head(server).await;

        assert!(matches!(result, DownloadResult::Success { .. }));
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert_eq!(std::fs::read(dir.join("list.txt.1.tmp")).unwrap(), body);
        assert!(std::fs::symlink_metadata(dir.join("list.txt.1.partial")).is_err());
    }

    /// `.info` that is a FIFO or a symlink reads as no metadata without
    /// blocking, and the next save replaces the entry without writing
    /// through it.
    #[test]
    fn metadata_fifo_or_symlink_neither_blocks_nor_is_written_through() {
        let temp = TempDir::new().unwrap();
        let dir = blocklists(&temp);
        let base = dir.join("ads_tracking_multi.db");
        std::fs::create_dir(&base).unwrap();
        mkfifo(&base.join(".info"));
        let fifo_base = base.clone();
        assert!(
            within_two_seconds(move || load_metadata(&test_downloader(), &fifo_base)).is_none()
        );

        std::fs::remove_file(base.join(".info")).unwrap();
        let victim = temp.path().join("victim.json");
        std::fs::write(&victim, br#"{"etag":"victim"}"#).unwrap();
        symlink(&victim, base.join(".info")).unwrap();
        symlink(&victim, base.join(".info.tmp")).unwrap();
        assert!(load_metadata(&test_downloader(), &base).is_none());

        save_metadata(&test_downloader(), &base, &FileMetadata::default()).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), br#"{"etag":"victim"}"#);
        assert!(std::fs::symlink_metadata(base.join(".info"))
            .unwrap()
            .file_type()
            .is_file());
    }
}
