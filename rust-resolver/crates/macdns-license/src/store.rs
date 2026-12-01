// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Persisted license file store and App fallback loader.
//!
//! All four files (`license.json`, `.fail-closed`, `.admission-journal`,
//! `.trusted-time`) serialize through `macdns_config::file_lock::acquire`.
//! Reads refuse symlinks (`O_NOFOLLOW`), directories, non-regular files, and
//! oversized payloads. Writes use `0600` temp files with explicit `fchmod`
//! (overriding process umask), `fsync`, and atomic `rename` after verifying
//! the destination is not a symlink.

use crate::models::{
    LicenseAdmissionJournalEntry, LicenseFailClosedState, LicenseInfo, LicenseState,
    LicenseTrustedTimeMark,
};
use macdns_config::file_lock;
use std::ffi::OsString;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Upper bound on any license state or sidecar file (1 MiB).
const MAX_LICENSE_FILE_BYTES: u64 = 1024 * 1024;

/// Typed outcome of reading `license.json`.
#[derive(Debug, Clone, PartialEq)]
pub enum LicenseStateLoadResult {
    Missing,
    Loaded(LicenseState),
    Invalid(String),
    IoFailure(String),
}

/// Typed outcome of reading `license.json.fail-closed`.
#[derive(Debug, Clone, PartialEq)]
pub enum FailClosedStateLoadResult {
    Missing,
    Loaded(LicenseFailClosedState),
    Invalid(String),
    IoFailure(String),
}

/// Typed outcome of reading `license.json.admission-journal`.
#[derive(Debug, Clone, PartialEq)]
pub enum AdmissionJournalLoadResult {
    Missing,
    Loaded(LicenseAdmissionJournalEntry),
    Invalid(String),
    IoFailure(String),
}

/// Typed outcome of reading `license.json.trusted-time`.
#[derive(Debug, Clone, PartialEq)]
pub enum TrustedTimeMarkLoadResult {
    Missing,
    MissingWithPersistedLicense { last_validated_at: Option<f64> },
    Loaded(LicenseTrustedTimeMark),
    Invalid(String),
    IoFailure(String),
    LockFailure(String),
}

/// Outcome of the App's file-based license fallback.
#[derive(Debug, Clone, PartialEq)]
pub struct AppFallbackOutcome {
    pub info: Option<LicenseInfo>,
    pub failure_description: Option<String>,
}

/// Classification of an optional sidecar file for [`resolve_app_fallback`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarLoadResult {
    Missing,
    Present,
    Invalid(String),
    IoFailure(String),
}

impl SidecarLoadResult {
    fn block_reason(&self, label: &str) -> Option<String> {
        match self {
            Self::Missing => None,
            Self::Present => Some(format!("{label} is present")),
            Self::Invalid(reason) => Some(format!("{label} is invalid: {reason}")),
            Self::IoFailure(reason) => Some(format!("{label} could not be read: {reason}")),
        }
    }
}

/// Reads and writes `license.json` and its sidecars under an exclusive flock.
#[derive(Debug, Clone)]
pub struct LicenseStateFileStore {
    path: PathBuf,
}

/// Outcome of loading and schema-validating raw persisted JSON bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawValidatedLoadResult {
    Missing,
    Loaded(Vec<u8>),
    Invalid(String),
    IoFailure(String),
}

impl LicenseStateFileStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn fail_closed_path(&self) -> PathBuf {
        sidecar_path(&self.path, "fail-closed")
    }

    pub fn admission_journal_path(&self) -> PathBuf {
        sidecar_path(&self.path, "admission-journal")
    }

    pub fn trusted_time_path(&self) -> PathBuf {
        sidecar_path(&self.path, "trusted-time")
    }

    /// Loads raw JSON bytes from `target` under the exclusive license lock and
    /// validates them against `T` without re-serializing (preventing 1-ULP
    /// Apple-reference-date <-> Unix-epoch float drift on round-trip).
    pub fn load_validated_bytes<T: serde::de::DeserializeOwned>(
        &self,
        target: &Path,
        label: &str,
    ) -> RawValidatedLoadResult {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => return RawValidatedLoadResult::IoFailure(err.to_string()),
        };
        match load_data(target, label) {
            DataLoadResult::Missing => RawValidatedLoadResult::Missing,
            DataLoadResult::Loaded(bytes) => match serde_json::from_slice::<T>(&bytes) {
                Ok(_) => RawValidatedLoadResult::Loaded(bytes),
                Err(err) => RawValidatedLoadResult::Invalid(err.to_string()),
            },
            DataLoadResult::IoFailure(reason) => RawValidatedLoadResult::IoFailure(reason),
        }
    }

    /// Validates `bytes` against `T` and writes them atomically (`0600`,
    /// `O_NOFOLLOW`) to `target` under the exclusive license lock.
    pub fn save_validated_bytes<T: serde::de::DeserializeOwned>(
        &self,
        target: &Path,
        bytes: &[u8],
        log_context: &str,
    ) -> bool {
        if let Err(err) = serde_json::from_slice::<T>(bytes) {
            log::error!("Failed to decode {log_context} for save: {err}");
            return false;
        }
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Failed to save {log_context}: {err}");
                return false;
            }
        };
        if let Err(err) = write_atomically(bytes, target) {
            log::error!("Failed to save {log_context}: {err}");
            return false;
        }
        true
    }

    pub fn load(&self) -> LicenseStateLoadResult {
        let _guard = match file_lock::acquire(&self.path) {
            Ok(guard) => guard,
            Err(err) => return LicenseStateLoadResult::IoFailure(err.to_string()),
        };
        load_license_unlocked(&self.path)
    }

    pub fn save(&self, state: &LicenseState) -> bool {
        let _guard = match file_lock::acquire(&self.path) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Failed to save license state: {err}");
                return false;
            }
        };
        let bytes = match serde_json::to_vec(state) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::error!("Failed to encode license state: {err}");
                return false;
            }
        };
        if let Err(err) = write_atomically(&bytes, &self.path) {
            log::error!("Failed to save license state: {err}");
            return false;
        }
        true
    }

    pub fn load_fail_closed_state(&self) -> FailClosedStateLoadResult {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => return FailClosedStateLoadResult::IoFailure(err.to_string()),
        };
        let target = self.fail_closed_path();
        match load_data(&target, "License fail-closed path") {
            DataLoadResult::Missing => FailClosedStateLoadResult::Missing,
            DataLoadResult::Loaded(bytes) => match serde_json::from_slice(&bytes) {
                Ok(state) => FailClosedStateLoadResult::Loaded(state),
                Err(err) => FailClosedStateLoadResult::Invalid(err.to_string()),
            },
            DataLoadResult::IoFailure(reason) => FailClosedStateLoadResult::IoFailure(reason),
        }
    }

    pub fn save_fail_closed_state(&self, state: &LicenseFailClosedState) -> bool {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Failed to save license fail-closed state: {err}");
                return false;
            }
        };
        let bytes = match serde_json::to_vec(state) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::error!("Failed to encode license fail-closed state: {err}");
                return false;
            }
        };
        if let Err(err) = write_atomically(&bytes, &self.fail_closed_path()) {
            log::error!("Failed to save license fail-closed state: {err}");
            return false;
        }
        true
    }

    pub fn clear_fail_closed_state(&self) -> bool {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Failed to clear license fail-closed state: {err}");
                return false;
            }
        };
        if let Err(err) = remove_file_if_present(
            &self.fail_closed_path(),
            "License fail-closed path is a directory",
        ) {
            log::error!("Failed to clear license fail-closed state: {err}");
            return false;
        }
        true
    }

    pub fn load_admission_journal(&self) -> AdmissionJournalLoadResult {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => return AdmissionJournalLoadResult::IoFailure(err.to_string()),
        };
        let target = self.admission_journal_path();
        match load_data(&target, "License admission journal path") {
            DataLoadResult::Missing => AdmissionJournalLoadResult::Missing,
            DataLoadResult::Loaded(bytes) => match serde_json::from_slice(&bytes) {
                Ok(entry) => AdmissionJournalLoadResult::Loaded(entry),
                Err(err) => AdmissionJournalLoadResult::Invalid(err.to_string()),
            },
            DataLoadResult::IoFailure(reason) => AdmissionJournalLoadResult::IoFailure(reason),
        }
    }

    pub fn save_admission_journal(&self, entry: &LicenseAdmissionJournalEntry) -> bool {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Failed to save license admission journal: {err}");
                return false;
            }
        };
        let bytes = match serde_json::to_vec(entry) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::error!("Failed to encode license admission journal: {err}");
                return false;
            }
        };
        if let Err(err) = write_atomically(&bytes, &self.admission_journal_path()) {
            log::error!("Failed to save license admission journal: {err}");
            return false;
        }
        true
    }

    pub fn clear_admission_journal(&self) -> bool {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Failed to clear license admission journal: {err}");
                return false;
            }
        };
        if let Err(err) = remove_file_if_present(
            &self.admission_journal_path(),
            "License admission journal path is a directory",
        ) {
            log::error!("Failed to clear license admission journal: {err}");
            return false;
        }
        true
    }

    pub fn load_trusted_time_mark(&self) -> TrustedTimeMarkLoadResult {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => return TrustedTimeMarkLoadResult::LockFailure(err.to_string()),
        };
        let target = self.trusted_time_path();
        match load_data(&target, "License trusted time path") {
            DataLoadResult::Missing => match load_data(&self.path, "License path") {
                DataLoadResult::Loaded(bytes) => {
                    let state = serde_json::from_slice::<LicenseState>(&bytes).ok();
                    TrustedTimeMarkLoadResult::MissingWithPersistedLicense {
                        last_validated_at: state.and_then(|s| s.last_validated_at),
                    }
                }
                DataLoadResult::Missing | DataLoadResult::IoFailure(_) => {
                    TrustedTimeMarkLoadResult::Missing
                }
            },
            DataLoadResult::Loaded(bytes) => match serde_json::from_slice(&bytes) {
                Ok(mark) => TrustedTimeMarkLoadResult::Loaded(mark),
                Err(err) => TrustedTimeMarkLoadResult::Invalid(err.to_string()),
            },
            DataLoadResult::IoFailure(reason) => TrustedTimeMarkLoadResult::IoFailure(reason),
        }
    }

    pub fn save_trusted_time_mark(&self, mark: &LicenseTrustedTimeMark) -> bool {
        let _guard = match file_lock::acquire_sibling_lock(&self.path) {
            Ok(guard) => guard,
            Err(err) => {
                log::error!("Failed to save trusted license time: {err}");
                return false;
            }
        };
        let bytes = match serde_json::to_vec(mark) {
            Ok(bytes) => bytes,
            Err(err) => {
                log::error!("Failed to encode trusted license time: {err}");
                return false;
            }
        };
        if let Err(err) = write_atomically(&bytes, &self.trusted_time_path()) {
            log::error!("Failed to save trusted license time: {err}");
            return false;
        }
        true
    }
}

/// App fallback loader matching `LicenseInfoFileFallback.load()` in Swift.
///
/// If the parent directory does not exist, returns `(None, None)` without
/// creating a lock file (fresh install).
pub fn app_fallback_load(path: &Path, now_unix: f64) -> AppFallbackOutcome {
    let Some(parent) = path.parent() else {
        return AppFallbackOutcome {
            info: None,
            failure_description: None,
        };
    };
    if !parent.exists() {
        return AppFallbackOutcome {
            info: None,
            failure_description: None,
        };
    }

    let _guard = match file_lock::acquire(path) {
        Ok(guard) => guard,
        Err(err) => {
            return AppFallbackOutcome {
                info: Some(LicenseInfo::fail_closed(now_unix)),
                failure_description: Some(err.to_string()),
            };
        }
    };

    let license = load_license_unlocked(path);
    let fail_closed = load_sidecar_unlocked::<LicenseFailClosedState>(
        &sidecar_path(path, "fail-closed"),
        "License fail-closed path",
    );
    let admission_journal = load_sidecar_unlocked::<LicenseAdmissionJournalEntry>(
        &sidecar_path(path, "admission-journal"),
        "License admission journal path",
    );

    resolve_app_fallback(license, fail_closed, admission_journal, now_unix)
}

/// Pure classification logic shared between [`app_fallback_load`] and the
/// `info_file_fallback` ABI op.
pub fn resolve_app_fallback(
    license: LicenseStateLoadResult,
    fail_closed: SidecarLoadResult,
    admission_journal: SidecarLoadResult,
    now_unix: f64,
) -> AppFallbackOutcome {
    let sidecar_block_reason = fail_closed
        .block_reason("License fail-closed marker")
        .or_else(|| admission_journal.block_reason("License admission journal"));

    match license {
        LicenseStateLoadResult::Missing => match sidecar_block_reason {
            None => AppFallbackOutcome {
                info: None,
                failure_description: None,
            },
            Some(reason) => AppFallbackOutcome {
                info: Some(LicenseInfo::fail_closed(now_unix)),
                failure_description: Some(reason),
            },
        },
        LicenseStateLoadResult::Loaded(state) => {
            let is_allowed = sidecar_block_reason.is_none() && state.is_active(now_unix);
            AppFallbackOutcome {
                info: Some(LicenseInfo::from_state(&state, is_allowed, None, now_unix)),
                failure_description: sidecar_block_reason,
            }
        }
        LicenseStateLoadResult::Invalid(reason) | LicenseStateLoadResult::IoFailure(reason) => {
            AppFallbackOutcome {
                info: Some(LicenseInfo::fail_closed(now_unix)),
                failure_description: Some(reason),
            }
        }
    }
}

fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(base.as_os_str());
    os.push(".");
    os.push(suffix);
    PathBuf::from(os)
}

fn load_license_unlocked(path: &Path) -> LicenseStateLoadResult {
    match load_data(path, "License path") {
        DataLoadResult::Missing => LicenseStateLoadResult::Missing,
        DataLoadResult::Loaded(bytes) => match serde_json::from_slice(&bytes) {
            Ok(state) => LicenseStateLoadResult::Loaded(state),
            Err(err) => LicenseStateLoadResult::Invalid(err.to_string()),
        },
        DataLoadResult::IoFailure(reason) => LicenseStateLoadResult::IoFailure(reason),
    }
}

fn load_sidecar_unlocked<T: serde::de::DeserializeOwned>(
    path: &Path,
    label: &str,
) -> SidecarLoadResult {
    match load_data(path, label) {
        DataLoadResult::Missing => SidecarLoadResult::Missing,
        DataLoadResult::Loaded(bytes) => match serde_json::from_slice::<T>(&bytes) {
            Ok(_) => SidecarLoadResult::Present,
            Err(err) => SidecarLoadResult::Invalid(err.to_string()),
        },
        DataLoadResult::IoFailure(reason) => SidecarLoadResult::IoFailure(reason),
    }
}

enum DataLoadResult {
    Missing,
    Loaded(Vec<u8>),
    IoFailure(String),
}

fn load_data(path: &Path, label: &str) -> DataLoadResult {
    let file = match open_read_nofollow(path, label) {
        Ok(file) => file,
        Err(result) => return result,
    };

    let metadata = match file.metadata() {
        Ok(meta) => meta,
        Err(err) => return DataLoadResult::IoFailure(err.to_string()),
    };
    if metadata.is_dir() {
        return DataLoadResult::IoFailure(format!("{label} is a directory"));
    }
    if !metadata.is_file() {
        return DataLoadResult::IoFailure(format!("{label} is not a regular file"));
    }
    if metadata.len() > MAX_LICENSE_FILE_BYTES {
        return DataLoadResult::IoFailure(format!(
            "{label} exceeds maximum size of {MAX_LICENSE_FILE_BYTES} bytes"
        ));
    }

    let mut buf = Vec::with_capacity(metadata.len() as usize);
    let mut limited = file.take(MAX_LICENSE_FILE_BYTES + 1);
    if let Err(err) = limited.read_to_end(&mut buf) {
        return DataLoadResult::IoFailure(err.to_string());
    }
    if buf.len() as u64 > MAX_LICENSE_FILE_BYTES {
        return DataLoadResult::IoFailure(format!(
            "{label} exceeds maximum size of {MAX_LICENSE_FILE_BYTES} bytes"
        ));
    }
    DataLoadResult::Loaded(buf)
}

#[cfg(unix)]
fn open_read_nofollow(path: &Path, label: &str) -> Result<std::fs::File, DataLoadResult> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|err| {
            if err.kind() == ErrorKind::NotFound {
                return DataLoadResult::Missing;
            }
            match err.raw_os_error() {
                Some(libc::ELOOP) => {
                    DataLoadResult::IoFailure(format!("{label} is a symbolic link"))
                }
                Some(libc::EISDIR) => DataLoadResult::IoFailure(format!("{label} is a directory")),
                _ => DataLoadResult::IoFailure(err.to_string()),
            }
        })
}

#[cfg(not(unix))]
fn open_read_nofollow(path: &Path, _label: &str) -> Result<std::fs::File, DataLoadResult> {
    std::fs::File::open(path).map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            DataLoadResult::Missing
        } else {
            DataLoadResult::IoFailure(err.to_string())
        }
    })
}

fn write_atomically(data: &[u8], target: &Path) -> Result<(), String> {
    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    if data.len() as u64 > MAX_LICENSE_FILE_BYTES {
        return Err(format!(
            "{} exceeds maximum size of {MAX_LICENSE_FILE_BYTES} bytes",
            target.display()
        ));
    }

    // Refuse to replace a symlink or directory at destination under the held lock.
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(format!("{} is a symbolic link", target.display()));
            }
            if meta.is_dir() {
                return Err(format!("{} is a directory", target.display()));
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(format!("cannot stat {}: {err}", target.display())),
    }

    let parent = target
        .parent()
        .ok_or_else(|| format!("{} has no parent directory", target.display()))?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no valid file name", target.display()))?;

    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));

    let mut file = create_temp_file_0600(&temp_path)?;
    if let Err(err) = file.write_all(data).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("failed to write {}: {err}", temp_path.display()));
    }
    drop(file);

    if let Err(err) = std::fs::rename(&temp_path, target) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(format!("failed to replace {file_name}: {err}"));
    }
    sync_parent_directory(parent)?;
    Ok(())
}

#[cfg(unix)]
fn sync_parent_directory(parent: &Path) -> Result<(), String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;

    let dir_path = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(dir_path)
        .map_err(|err| {
            format!(
                "failed to open parent directory {}: {err}",
                dir_path.display()
            )
        })?;
    dir.sync_all().map_err(|err| {
        format!(
            "failed to fsync parent directory {}: {err}",
            dir_path.display()
        )
    })
}

#[cfg(not(unix))]
fn sync_parent_directory(_parent: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn create_temp_file_0600(path: &Path) -> Result<std::fs::File, String> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|err| {
            format!(
                "failed to create temporary license file at {}: {err}",
                path.display()
            )
        })?;

    // Override any restrictive or permissive process umask directly on the open fd.
    // SAFETY: `file` owns a valid open file descriptor for the duration of the call.
    if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
        let err = std::io::Error::last_os_error();
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(format!("fchmod failed for {}: {err}", path.display()));
    }

    Ok(file)
}

#[cfg(not(unix))]
fn create_temp_file_0600(path: &Path) -> Result<std::fs::File, String> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|err| {
            format!(
                "failed to create temporary license file at {}: {err}",
                path.display()
            )
        })
}

fn remove_file_if_present(target: &Path, directory_error: &str) -> Result<(), String> {
    match std::fs::symlink_metadata(target) {
        Ok(meta) => {
            if meta.is_dir() {
                return Err(directory_error.to_string());
            }
            std::fs::remove_file(target).map_err(|err| err.to_string())?;
            if let Some(parent) = target.parent() {
                sync_parent_directory(parent)?;
            }
            Ok(())
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::LicenseFailClosedReason;
    use tempfile::TempDir;

    #[test]
    fn auxiliary_files_remain_durable_when_license_json_is_a_directory() {
        let dir = TempDir::new().expect("tempdir");
        let license_path = dir.path().join("license.json");
        std::fs::create_dir(&license_path).expect("create directory at license.json");

        let store = LicenseStateFileStore::new(&license_path);
        assert!(matches!(store.load(), LicenseStateLoadResult::IoFailure(_)));

        let latch = LicenseFailClosedState {
            reason: LicenseFailClosedReason::StateLoadFailed,
            engaged_at: Some(1_700_000_000.0),
        };
        assert!(
            store.save_fail_closed_state(&latch),
            "fail-closed latch must persist even when license.json is a directory"
        );
        assert_eq!(
            store.load_fail_closed_state(),
            FailClosedStateLoadResult::Loaded(latch)
        );
        assert!(store.clear_fail_closed_state());
        assert_eq!(
            store.load_fail_closed_state(),
            FailClosedStateLoadResult::Missing
        );

        let mark = LicenseTrustedTimeMark {
            server_time: 1_700_000_000.0,
        };
        assert!(store.save_trusted_time_mark(&mark));
        assert_eq!(
            store.load_trusted_time_mark(),
            TrustedTimeMarkLoadResult::Loaded(mark)
        );

        let entry = LicenseAdmissionJournalEntry {
            armed_at: 1_700_000_000.0,
        };
        assert!(store.save_admission_journal(&entry));
        assert_eq!(
            store.load_admission_journal(),
            AdmissionJournalLoadResult::Loaded(entry)
        );
        assert!(store.clear_admission_journal());
    }
}
