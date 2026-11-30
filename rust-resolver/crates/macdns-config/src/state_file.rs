// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Reading and replacing the `state.json` file itself. Callers hold the
//! `state.json.lock` ([`crate::file_lock`]) around every call.
//!
//! [`read`] accepts exactly the files `StateFileLock.loadUnlocked` accepted,
//! except where the Wave 1 plan settled otherwise:
//!
//! - every encoding `json_codec::parse_disk` reads, one trailing comma, the
//!   first of two duplicate keys;
//! - Foundation's nesting limit: 513 open containers when the innermost one
//!   is empty, 512 when it holds anything ([`within_read_depth`]);
//! - numbers keep their exact value, so `1e310` no longer refuses the file;
//! - a file above 16 MiB is never read ([`StateRead::TooLarge`]);
//! - a path that is not a regular file is an I/O failure, and opening never
//!   blocks on a FIFO.
//!
//! Symlinks are followed, as Foundation followed them.

use crate::json_codec::{self, DiskParseError, JsonObject, ParseError, RawJsonValue};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// The largest `state.json` any op reads or writes: 16 MiB.
pub const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Open containers a `state.json` read may reach (see [`within_read_depth`]).
pub const MAX_READ_CONTAINERS: usize = json_codec::MAX_JSON_DEPTH + 1;

/// What reading `state.json` found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateRead {
    Missing,
    Valid(JsonObject),
    /// The bytes are not a JSON object this build reads. The text names why.
    Invalid(String),
    /// The file is larger than [`MAX_STATE_FILE_BYTES`] and was not parsed.
    TooLarge(u64),
    /// The file could not be read. The text names the failure.
    Io(String),
}

/// Reads and parses `state_path`.
pub fn read(state_path: &Path) -> StateRead {
    let bytes = match read_bytes(state_path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return StateRead::Missing,
        Err(outcome) => return outcome,
    };
    let value = match json_codec::parse_disk(&bytes, MAX_READ_CONTAINERS) {
        Ok(value) => value,
        Err(DiskParseError::Encoding(error)) => {
            return StateRead::Invalid(format!(
                "state.json is not {:?} text at byte {}",
                error.encoding, error.offset
            ))
        }
        Err(DiskParseError::Parse(ParseError::DepthExceeded { .. })) => {
            return StateRead::Invalid(depth_message())
        }
        Err(DiskParseError::Parse(ParseError::Invalid { offset })) => {
            return StateRead::Invalid(format!(
                "state.json is not valid JSON (stopped at byte {offset} of its text)"
            ))
        }
    };
    if !within_read_depth(&value) {
        return StateRead::Invalid(depth_message());
    }
    match value {
        RawJsonValue::Object(document) => StateRead::Valid(document),
        _ => StateRead::Invalid("the root of state.json is not a JSON object".to_owned()),
    }
}

fn depth_message() -> String {
    format!("state.json nests deeper than the {MAX_READ_CONTAINERS} containers Foundation reads")
}

/// The bytes of `state_path` as they are, `None` when it does not exist,
/// with the checks and outcomes of [`read`] before parsing: a backup keeps
/// exactly what a reader would have read.
pub fn read_raw(state_path: &Path) -> Result<Option<Vec<u8>>, StateRead> {
    read_bytes(state_path)
}

/// The file's bytes, `None` when it does not exist. Never reads past
/// [`MAX_STATE_FILE_BYTES`] + 1, so a file that grows meanwhile is refused
/// instead of read unbounded.
fn read_bytes(state_path: &Path) -> Result<Option<Vec<u8>>, StateRead> {
    let io =
        |error: io::Error| StateRead::Io(format!("cannot read {}: {error}", state_path.display()));
    let file = match open_nonblocking(state_path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io(error)),
    };
    let metadata = file.metadata().map_err(io)?;
    if metadata.is_dir() {
        return Err(StateRead::Io(format!(
            "{} is a directory",
            state_path.display()
        )));
    }
    if !metadata.is_file() {
        return Err(StateRead::Io(format!(
            "{} is not a regular file",
            state_path.display()
        )));
    }
    if metadata.len() > MAX_STATE_FILE_BYTES {
        return Err(StateRead::TooLarge(metadata.len()));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(io)?;
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(StateRead::TooLarge(bytes.len() as u64));
    }
    Ok(Some(bytes))
}

/// `O_NONBLOCK` keeps a FIFO at the path from blocking the open. It has no
/// effect on the regular file that is read afterwards.
fn open_nonblocking(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

/// Foundation's `jsonObject(with:)` nesting limit, which reads 513 open
/// containers only when the innermost is empty: anything inside a container
/// counts as one more level. `value` was parsed with at most
/// [`MAX_READ_CONTAINERS`] containers.
pub fn within_read_depth(value: &RawJsonValue) -> bool {
    let mut pending = vec![(value, 0usize)];
    while let Some((node, enclosing)) = pending.pop() {
        let depth = enclosing + 1;
        let children: Vec<&RawJsonValue> = match node {
            RawJsonValue::Array(items) => items.iter().collect(),
            RawJsonValue::Object(object) => object.iter().map(|(_, child)| child).collect(),
            _ => continue,
        };
        if depth >= MAX_READ_CONTAINERS && !children.is_empty() {
            return false;
        }
        pending.extend(children.into_iter().map(|child| (child, depth)));
    }
    true
}

/// The text a writer renames over `state.json`, at most
/// [`MAX_STATE_FILE_BYTES`]: the pretty layout every MacDNS build writes, or,
/// when that indentation alone would pass the limit, the same value compact
/// with keys sorted. One indented line per array element turns a 16.1 MB file
/// of 700 000 numbers into about 20 MB, and a file this build read must stay
/// writable. Numbers keep their lexeme in both layouts. `None` when even the
/// compact text is over the limit.
pub fn file_text(document: &RawJsonValue) -> Option<String> {
    let limit = MAX_STATE_FILE_BYTES as usize;
    json_codec::to_pretty_json_text(document, limit)
        .or_else(|| json_codec::to_lexeme_json_text(document, limit, true))
}

/// Replaces `state_path` with `bytes` through a temporary file in the same
/// directory and a rename, so a reader sees the old file or the new one,
/// never a mix. A symlink at `state_path` is replaced by the new file, as
/// Foundation's atomic write replaced it. Refuses more than
/// [`MAX_STATE_FILE_BYTES`] before touching the disk.
///
/// The new file keeps the permission bits of the file it replaces (of the
/// target, through a symlink), without setuid, setgid or sticky, so a
/// `0600` file never becomes readable by others. The temporary file is
/// created `0600` and takes those bits only once written. A file that did
/// not exist gets `0666` less the umask, as Foundation's atomic write gave.
/// Elsewhere the new file takes the platform's default permissions.
pub fn write_atomic(state_path: &Path, bytes: &[u8]) -> io::Result<()> {
    if bytes.len() as u64 > MAX_STATE_FILE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "the new state.json would be {} bytes, above the {MAX_STATE_FILE_BYTES}-byte limit",
                bytes.len()
            ),
        ));
    }
    #[cfg(unix)]
    let kept_mode = {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(state_path) {
            Ok(metadata) => Some(metadata.permissions().mode() & 0o777),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error),
        }
    };
    let temporary = temporary_path(state_path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(kept_mode.map_or(0o666, |_| 0o600));
    }
    let written = options
        .open(&temporary)
        .and_then(|mut file| {
            file.write_all(bytes)?;
            #[cfg(unix)]
            if let Some(mode) = kept_mode {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
            }
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&temporary, state_path));
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

fn temporary_path(state_path: &Path) -> io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let name = state_path.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} names no file", state_path.display()),
        )
    })?;
    let mut temporary = std::ffi::OsString::from(".");
    temporary.push(name);
    temporary.push(format!(
        ".tmp-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    Ok(state_path.with_file_name(temporary))
}

/// Renames `from` to `to` and fails with `AlreadyExists` instead of
/// replacing an existing `to`, so a quarantine never overwrites an earlier
/// one. A symlink at `from` is moved, not its target.
pub fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(any(target_os = "macos", all(target_os = "linux", target_env = "gnu")))]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c_path = |path: &Path| {
            CString::new(path.as_os_str().as_bytes())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path holds a NUL byte"))
        };
        let (from, to) = (c_path(from)?, c_path(to)?);
        // SAFETY: both arguments are valid NUL-terminated paths that outlive
        // the call.
        #[cfg(target_os = "macos")]
        let status = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
        // SAFETY: as above, relative to the working directory like rename(2).
        #[cfg(target_os = "linux")]
        let status = unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if status == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    // No atomic no-replace rename here: the check and the rename race with
    // another writer of `to`, which only the state lock holders can be.
    #[cfg(not(any(target_os = "macos", all(target_os = "linux", target_env = "gnu"))))]
    {
        if std::fs::symlink_metadata(to).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", to.display()),
            ));
        }
        std::fs::rename(from, to)
    }
}

#[cfg(test)]
mod tests;
