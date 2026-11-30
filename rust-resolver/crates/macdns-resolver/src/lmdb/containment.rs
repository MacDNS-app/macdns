// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! fd-relative containment for the LMDB trees under `blocklists/`.
//!
//! The parent of `blocklists/` is trusted and opened by path. Everything below
//! it is reached one component at a time with `openat(O_NOFOLLOW)` and held as
//! a directory descriptor in a [`VerifiedDirChain`]. Deletes, writes and
//! reads go through those descriptors, so a symlink or a swapped directory
//! anywhere below the trusted parent yields [`BlocklistError::Containment`]
//! instead of redirecting a delete or a write outside the tree. Callers that
//! defer work re-check the named path with [`revalidate_named_ancestry`]
//! before each mutation, because a held descriptor keeps pointing at a
//! directory that was moved away.

use super::{BlocklistError, Result};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

/// Ceiling for a `.info` metadata file.
pub(crate) const INFO_MAX_BYTES: usize = 64 * 1024;
/// Ceiling for a `.current` pointer file.
pub(crate) const POINTER_MAX_BYTES: usize = 256;
/// LMDB trees are two levels deep. Anything deeper was not written by MacDNS.
const MAX_REMOVE_DEPTH: usize = 16;
const DIR_MODE: libc::mode_t = 0o700;
const FILE_MODE: libc::c_uint = 0o600;
const CURRENT_POINTER: &CStr = c".current";
const INFO_FILE: &CStr = c".info";
const DATA_FILE: &CStr = c"data.mdb";
const LOCK_FILE: &CStr = c"lock.mdb";

/// `(st_dev, st_ino)` of a filesystem entry, read without following symlinks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FileId {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryKind {
    Directory,
    Regular,
    Symlink,
    /// FIFO, socket or device. Never opened.
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct EntryStat {
    pub id: FileId,
    pub kind: EntryKind,
}

impl EntryStat {
    // `st_dev` and `st_mode` are narrower on Darwin than on Linux.
    #[allow(clippy::unnecessary_cast)]
    fn from_stat(st: &libc::stat) -> Self {
        let format = (st.st_mode as u32) & (libc::S_IFMT as u32);
        let kind = if format == libc::S_IFDIR as u32 {
            EntryKind::Directory
        } else if format == libc::S_IFREG as u32 {
            EntryKind::Regular
        } else if format == libc::S_IFLNK as u32 {
            EntryKind::Symlink
        } else {
            EntryKind::Other
        };
        Self {
            id: FileId {
                dev: st.st_dev as u64,
                ino: st.st_ino as u64,
            },
            kind,
        }
    }
}

/// Directory descriptors from the trusted parent of `blocklists/` down to
/// one directory inside it, each recorded with the identity it had when it
/// was opened by name.
#[derive(Clone, Debug)]
pub(crate) struct VerifiedDirChain {
    parent: Arc<OwnedFd>,
    /// `blocklists/` first, then every descended component. Never empty.
    steps: Vec<ChainStep>,
    path: PathBuf,
}

#[derive(Clone, Debug)]
struct ChainStep {
    name: CString,
    id: FileId,
    fd: Arc<OwnedFd>,
}

impl VerifiedDirChain {
    /// The nominal path of the innermost directory, for logs and for APIs
    /// such as `heed::EnvOpenOptions::open` that only take a path. Re-check
    /// with [`revalidate_named_ancestry`] after using it.
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// The innermost directory.
    pub(crate) fn dir_fd(&self) -> BorrowedFd<'_> {
        self.last().fd.as_fd()
    }

    pub(crate) fn dir_id(&self) -> FileId {
        self.last().id
    }

    /// Identities from `blocklists/` to the innermost directory.
    pub(crate) fn ancestry(&self) -> Vec<FileId> {
        self.steps.iter().map(|step| step.id).collect()
    }

    /// Extends the chain by the relative path `rel`, one component at a time
    /// with `openat(O_DIRECTORY | O_NOFOLLOW)`. With `create`, each missing
    /// component is made with `mkdirat(0o700)` first. A symlink or a
    /// non-directory is `Containment`. A missing component without `create`
    /// is `Io` with `ErrorKind::NotFound`.
    pub(crate) fn descend(&self, rel: &Path, create: bool) -> Result<VerifiedDirChain> {
        let mut chain = self.clone();
        for component in rel.components() {
            let Component::Normal(name) = component else {
                return Err(BlocklistError::Containment(format!(
                    "relative blocklist path {} must hold only plain names",
                    rel.display()
                )));
            };
            let cname = entry_name(name)?;
            let display = chain.path.join(name);
            let (fd, id) = open_dir_step(chain.dir_fd(), &cname, create, &display)?;
            chain.steps.push(ChainStep {
                name: cname,
                id,
                fd: Arc::new(fd),
            });
            chain.path = display;
        }
        Ok(chain)
    }

    fn last(&self) -> &ChainStep {
        self.steps
            .last()
            .expect("a verified chain always holds the trusted root")
    }
}

/// Opens `blocklists_dir` under its parent. The parent is trusted and opened
/// by path. The last component is opened with `openat(O_DIRECTORY |
/// O_NOFOLLOW)`, so a symlinked or non-directory root is `Containment`. A
/// missing root is created with `mkdirat(0o700)` when `create_if_missing`,
/// and otherwise is `Io` with `ErrorKind::NotFound`.
pub(crate) fn open_trusted_blocklists_root(
    blocklists_dir: &Path,
    create_if_missing: bool,
) -> Result<VerifiedDirChain> {
    let Some(Component::Normal(root_name)) = blocklists_dir.components().next_back() else {
        return Err(BlocklistError::Containment(format!(
            "blocklists directory {} must end in a plain name",
            blocklists_dir.display()
        )));
    };
    let parent_path = blocklists_dir
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent_c = CString::new(parent_path.as_os_str().as_bytes()).map_err(|_| {
        BlocklistError::Containment(format!(
            "blocklists parent {} holds a NUL byte",
            parent_path.display()
        ))
    })?;
    // SAFETY: `parent_c` is a valid NUL-terminated string for the call.
    let parent_raw = unsafe {
        libc::open(
            parent_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if parent_raw < 0 {
        let error = std::io::Error::last_os_error();
        return Err(io_context(
            error,
            &format!("open blocklists parent {}", parent_path.display()),
        ));
    }
    // SAFETY: `open` returned a fresh descriptor that nothing else owns.
    let parent = unsafe { OwnedFd::from_raw_fd(parent_raw) };

    let cname = entry_name(root_name)?;
    let (fd, id) = open_dir_step(parent.as_fd(), &cname, create_if_missing, blocklists_dir)?;
    Ok(VerifiedDirChain {
        parent: Arc::new(parent),
        steps: vec![ChainStep {
            name: cname,
            id,
            fd: Arc::new(fd),
        }],
        path: blocklists_dir.to_path_buf(),
    })
}

/// Re-resolves every named component of `chain`, from the trusted parent
/// down, with `fstatat(AT_SYMLINK_NOFOLLOW)` on the parent's descriptor, and
/// requires each to still be a directory with its recorded identity. `leaf`
/// adds a directory entry inside the chain (an LMDB env). `env_files` adds
/// `data.mdb` and `lock.mdb` as regular files with these identities, inside
/// `leaf` when given and inside the chain's innermost directory otherwise.
/// Any missing, swapped or symlinked component is `Containment`.
pub(crate) fn revalidate_named_ancestry(
    chain: &VerifiedDirChain,
    leaf: Option<(&OsStr, FileId)>,
    env_files: Option<(FileId, FileId)>,
) -> Result<()> {
    let mut dir = chain.parent.as_fd();
    let mut display = chain.path.clone();
    for _ in 1..chain.steps.len() {
        display.pop();
    }
    for (index, step) in chain.steps.iter().enumerate() {
        if index > 0 {
            display.push(OsStr::from_bytes(step.name.as_bytes()));
        }
        expect_entry(dir, &step.name, EntryKind::Directory, step.id, &display)?;
        dir = step.fd.as_fd();
    }

    let leaf_fd = match leaf {
        Some((name, id)) => {
            let cname = entry_name(name)?;
            let leaf_display = chain.path.join(name);
            expect_entry(dir, &cname, EntryKind::Directory, id, &leaf_display)?;
            if env_files.is_some() {
                let (fd, opened) = open_dir_step(dir, &cname, false, &leaf_display)
                    .map_err(|error| vanished_as_containment(error, &leaf_display))?;
                if opened != id {
                    return Err(swapped(&leaf_display));
                }
                Some((fd, leaf_display))
            } else {
                None
            }
        }
        None => None,
    };

    if let Some((data, lock)) = env_files {
        let (env_dir, env_display) = match &leaf_fd {
            Some((fd, display)) => (fd.as_fd(), display.clone()),
            None => (dir, chain.path.clone()),
        };
        expect_entry(
            env_dir,
            DATA_FILE,
            EntryKind::Regular,
            data,
            &env_display.join("data.mdb"),
        )?;
        expect_entry(
            env_dir,
            LOCK_FILE,
            EntryKind::Regular,
            lock,
            &env_display.join("lock.mdb"),
        )?;
    }
    Ok(())
}

/// Removes the entry `name` inside `dir_fd` without following symlinks. A
/// symlink, file or FIFO is unlinked. A directory is emptied through its own
/// descriptor and then removed, so the walk never leaves the subtree. A
/// missing entry is success.
pub(crate) fn remove_tree_at(dir_fd: BorrowedFd<'_>, name: &OsStr) -> Result<()> {
    let cname = entry_name(name)?;
    remove_entry_at(dir_fd, &cname, 0)
}

/// Replaces `name` in the chain's innermost directory with `bytes`. The data
/// goes to `<name>.tmp`, created with `openat(O_CREAT | O_EXCL | O_NOFOLLOW,
/// 0o600)`, then fsync, `renameat` and a directory fsync. A stale entry at
/// the temp name is unlinked, never followed, so a symlink planted there
/// leaves its target untouched. A symlink at `name` itself is replaced, not
/// written through.
pub(crate) fn write_file_atomic_under_dir(
    chain: &VerifiedDirChain,
    name: &OsStr,
    bytes: &[u8],
) -> Result<()> {
    let cname = entry_name(name)?;
    let mut tmp_name = name.to_os_string();
    tmp_name.push(".tmp");
    let ctmp = entry_name(&tmp_name)?;
    revalidate_named_ancestry(chain, None, None)?;

    let dir = chain.dir_fd();
    let mut file = match create_new_file_raw(dir, &ctmp) {
        Ok(file) => file,
        Err(error) if error.raw_os_error() == Some(libc::EEXIST) => {
            unlink_at(dir, &ctmp, 0)?;
            create_new_file_raw(dir, &ctmp)?
        }
        Err(error) => return Err(io_context(error, "create temp file")),
    };
    let written = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        rename_raw(dir, &ctmp, &cname)?;
        sync_dir_raw(dir)
    })();
    if let Err(error) = written {
        let _ = unlink_at(dir, &ctmp, 0);
        return Err(io_context(
            error,
            &format!("write {}", chain.path.join(name).display()),
        ));
    }
    Ok(())
}

/// Creates `name` inside `dir_fd` with `openat(O_WRONLY | O_CREAT | O_EXCL |
/// O_NOFOLLOW, 0o600)`. Any existing entry, a symlink included, is `EEXIST`.
pub(crate) fn create_new_file_at(dir_fd: BorrowedFd<'_>, name: &OsStr) -> Result<File> {
    let cname = entry_name(name)?;
    create_new_file_raw(dir_fd, &cname).map_err(|error| io_context(error, "create file"))
}

/// `renameat` of `from` to `to` inside one directory. Neither name is
/// followed: a symlink at `to` is replaced.
pub(crate) fn rename_entry_at(dir_fd: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> Result<()> {
    let cfrom = entry_name(from)?;
    let cto = entry_name(to)?;
    rename_raw(dir_fd, &cfrom, &cto).map_err(|error| io_context(error, "rename entry"))
}

/// Flushes a directory's entries to disk (`F_FULLFSYNC` on Darwin).
pub(crate) fn sync_dir_fd(dir_fd: BorrowedFd<'_>) -> Result<()> {
    sync_dir_raw(dir_fd).map_err(|error| io_context(error, "sync directory"))
}

/// Names inside `dir_fd`, without `.` and `..`.
pub(crate) fn list_entries(dir_fd: BorrowedFd<'_>) -> Result<Vec<OsString>> {
    Ok(list_dir(dir_fd)?
        .into_iter()
        .map(|name| OsString::from_vec(name.into_bytes()))
        .collect())
}

/// Modification time of `name` inside `dir_fd`, read without following a
/// symlink. `None` when the entry is missing.
pub(crate) fn modified_at_nofollow(
    dir_fd: BorrowedFd<'_>,
    name: &OsStr,
) -> Result<Option<std::time::SystemTime>> {
    let cname = entry_name(name)?;
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` is writable for one `stat` and `cname` is NUL-terminated.
    let rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            cname.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(io_context(error, "stat entry"));
    }
    // SAFETY: `fstatat` succeeded and filled `st`.
    let st = unsafe { st.assume_init_ref() };
    let (secs, nanos) = (st.st_mtime, st.st_mtime_nsec);
    let since_epoch =
        std::time::Duration::new(secs.max(0) as u64, nanos.clamp(0, 999_999_999) as u32);
    Ok(Some(std::time::UNIX_EPOCH + since_epoch))
}

/// Opens the regular file `name` inside `dir_fd` for reading. A symlink,
/// FIFO or other non-regular entry is `Containment` and is never opened. A
/// missing entry is `Io` with `ErrorKind::NotFound`.
pub(crate) fn open_regular_file_at(dir_fd: BorrowedFd<'_>, name: &OsStr) -> Result<File> {
    let cname = entry_name(name)?;
    let display = || Path::new(name).to_path_buf();
    let before = stat_at_raw(dir_fd, &cname).map_err(|error| io_context(error, "stat file"))?;
    if before.kind != EntryKind::Regular {
        return Err(not_regular(&display(), before.kind));
    }
    let fd = open_at(
        dir_fd,
        &cname,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    )
    .map_err(|error| match error.raw_os_error() {
        Some(libc::ELOOP) => not_regular(&display(), EntryKind::Symlink),
        _ => io_context(error, "open file"),
    })?;
    if fstat_fd(fd.as_fd()).map_err(|error| io_context(error, "fstat"))? != before {
        return Err(swapped(&display()));
    }
    Ok(File::from(fd))
}

/// Removes the directory `name` inside `dir_fd` only when it is empty. A
/// non-empty directory is `Config` and is left as it is. A missing entry is
/// success.
pub(crate) fn remove_empty_dir_at(dir_fd: BorrowedFd<'_>, name: &OsStr) -> Result<()> {
    let cname = entry_name(name)?;
    // SAFETY: `cname` is NUL-terminated and `dir_fd` is an open descriptor.
    let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), cname.as_ptr(), libc::AT_REMOVEDIR) };
    if rc == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::ENOENT) => Ok(()),
        Some(libc::ENOTEMPTY) | Some(libc::EEXIST) => Err(BlocklistError::Config(format!(
            "{} is not empty",
            name.to_string_lossy()
        ))),
        Some(libc::ENOTDIR) => Err(not_regular_dir(Path::new(name), EntryKind::Other)),
        _ => Err(io_context(error, "remove directory")),
    }
}

/// Fixtures shared by the containment tests of `lmdb` and the scheduler.
#[cfg(test)]
pub(crate) mod test_support {
    use super::FileId;
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    pub(crate) fn mkfifo(path: &Path) {
        let c = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    }

    /// Fails the test instead of hanging it when `f` blocks.
    pub(crate) fn within_two_seconds<T: Send + 'static>(
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(Duration::from_secs(2))
            .expect("call blocked on a FIFO")
    }

    pub(crate) fn file_id(path: &Path) -> FileId {
        use std::os::unix::fs::MetadataExt;
        let metadata = std::fs::symlink_metadata(path).unwrap();
        FileId {
            dev: metadata.dev(),
            ino: metadata.ino(),
        }
    }

    pub(crate) fn is_containment<T>(result: &crate::lmdb::Result<T>) -> bool {
        matches!(result, Err(crate::lmdb::BlocklistError::Containment(_)))
    }

    /// Creates the LMDB env at `path` the way the scheduler does, through
    /// `BlocklistDb::open_for_write_in` with the parent of `path` as the
    /// trusted root. The parent is created when missing.
    pub(crate) fn create_env(
        path: impl AsRef<Path>,
    ) -> crate::lmdb::Result<crate::lmdb::BlocklistDb> {
        let path = path.as_ref();
        let parent = path.parent().expect("an env path has a parent");
        std::fs::create_dir_all(parent)?;
        let root = super::open_trusted_blocklists_root(parent, false)?;
        let name = path.file_name().expect("an env path has a name");
        crate::lmdb::BlocklistDb::open_for_write_in(&root, name).map(|(db, _)| db)
    }

    /// The trusted root and base name for a test that names a base by path:
    /// the parent of `base_path` opened as the `blocklists/` root, created
    /// when missing.
    pub(crate) fn base_parent(base_path: &Path) -> (super::VerifiedDirChain, std::ffi::OsString) {
        let parent = base_path.parent().expect("a base path has a parent");
        let root = super::open_trusted_blocklists_root(parent, true).unwrap();
        let name = base_path.file_name().expect("a base path has a name");
        (root, name.to_os_string())
    }

    /// `name.<digest>.db` beside the base `name.db`.
    pub(crate) fn versioned_db_path(base_path: &Path, digest: &str) -> std::path::PathBuf {
        let name = base_path.file_name().expect("a base path has a name");
        base_path.with_file_name(crate::lmdb::paths::versioned_db_name(name, digest))
    }

    /// A valid env for `digest` beside `base_path`, named by the base's
    /// `.current`, as a finished refresh leaves them.
    pub(crate) fn publish_env(base_path: &Path, digest: &str) -> std::path::PathBuf {
        let versioned = versioned_db_path(base_path, digest);
        drop(create_env(&versioned).unwrap());
        let (root, base_name) = base_parent(base_path);
        crate::lmdb::paths::publish_current_db_path_in(
            &root,
            &base_name,
            versioned.file_name().unwrap(),
        )
        .unwrap();
        versioned
    }
}

/// Fault injection for the containment tests: a closure armed for a named
/// point runs once, on the arming thread, when production code reaches it.
#[cfg(test)]
pub(crate) mod test_hooks {
    use std::cell::RefCell;

    type Hook = Box<dyn FnOnce()>;

    thread_local! {
        static HOOKS: RefCell<Vec<(&'static str, Hook)>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn arm(point: &'static str, hook: impl FnOnce() + 'static) {
        HOOKS.with(|hooks| hooks.borrow_mut().push((point, Box::new(hook))));
    }

    pub(crate) fn fire(point: &'static str) {
        let hook = HOOKS.with(|hooks| {
            let mut hooks = hooks.borrow_mut();
            let index = hooks.iter().position(|(name, _)| *name == point)?;
            Some(hooks.remove(index).1)
        });
        if let Some(hook) = hook {
            hook();
        }
    }
}

/// `fstatat(AT_SYMLINK_NOFOLLOW)` of `name` inside `dir_fd`. `None` when the
/// entry is missing.
pub(crate) fn stat_at_nofollow(dir_fd: BorrowedFd<'_>, name: &OsStr) -> Result<Option<EntryStat>> {
    let cname = entry_name(name)?;
    match stat_at_raw(dir_fd, &cname) {
        Ok(stat) => Ok(Some(stat)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_context(error, "stat entry")),
    }
}

/// Reads `.info` inside `dir_fd`, at most [`INFO_MAX_BYTES`]. `None` when it
/// is missing. A symlink, FIFO or other non-regular entry is `Containment`
/// and is never opened or followed, so it cannot block the caller. A larger
/// file is `Validation`.
pub(crate) fn read_metadata_bounded_nonblocking(dir_fd: BorrowedFd<'_>) -> Result<Option<Vec<u8>>> {
    match read_regular_bounded(dir_fd, INFO_FILE, INFO_MAX_BYTES)? {
        Bounded::Missing => Ok(None),
        Bounded::Bytes(bytes) => Ok(Some(bytes)),
        Bounded::TooLarge => Err(BlocklistError::Validation(format!(
            ".info exceeds {INFO_MAX_BYTES} bytes"
        ))),
    }
}

/// What a base directory's `.current` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PointerRead {
    /// `.current` holds this name, whitespace-trimmed. Not yet checked
    /// against the publisher's grammar.
    Pointer(String),
    /// No `.current`, and `data.mdb` is a regular file: a legacy env at the
    /// base itself.
    Legacy,
    /// Neither `.current` nor `data.mdb` exists.
    PendingMissing,
}

/// Reads `.current` inside `base_fd`, at most [`POINTER_MAX_BYTES`]. A
/// symlink, FIFO or other non-regular `.current` or `data.mdb` is
/// `Containment` and is never opened or followed. A pointer above the
/// ceiling is `Containment`. A pointer that is not UTF-8 is
/// `InvalidPointerName`.
pub(crate) fn read_pointer_bounded_nonblocking(base_fd: BorrowedFd<'_>) -> Result<PointerRead> {
    match read_regular_bounded(base_fd, CURRENT_POINTER, POINTER_MAX_BYTES)? {
        Bounded::Bytes(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| {
                BlocklistError::InvalidPointerName("blocklist current pointer is not UTF-8".into())
            })?;
            Ok(PointerRead::Pointer(text.trim().to_string()))
        }
        Bounded::TooLarge => Err(BlocklistError::Containment(format!(
            "blocklist current pointer exceeds {POINTER_MAX_BYTES} bytes"
        ))),
        Bounded::Missing => match stat_at_raw(base_fd, DATA_FILE) {
            Ok(stat) if stat.kind == EntryKind::Regular => Ok(PointerRead::Legacy),
            Ok(stat) => Err(BlocklistError::Containment(format!(
                "blocklist base data.mdb is a {:?}, not a regular file",
                stat.kind
            ))),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(PointerRead::PendingMissing),
            Err(error) => Err(io_context(error, "stat data.mdb")),
        },
    }
}

/// Identity of an LMDB env directory and its files, read with
/// `fstatat(AT_SYMLINK_NOFOLLOW)` only. Neither `data.mdb` nor `lock.mdb` is
/// opened, so taking it never disturbs a live env or blocks on a FIFO.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedEnvIdentity {
    /// `blocklists/` to the directory holding the env.
    pub ancestry: Vec<FileId>,
    pub env: FileId,
    pub data: FileId,
    /// `None` until LMDB has opened the env once.
    pub lock: Option<FileId>,
}

impl VerifiedEnvIdentity {
    /// Revalidates `chain`, then reads the env directory `env_name` inside it.
    /// A missing env or `data.mdb` is `Io` with `ErrorKind::NotFound`. A
    /// symlink or non-regular entry is `Containment`.
    pub(crate) fn capture(chain: &VerifiedDirChain, env_name: &OsStr) -> Result<Self> {
        revalidate_named_ancestry(chain, None, None)?;
        let cname = entry_name(env_name)?;
        let display = chain.path.join(env_name);
        let (env_fd, env) = open_dir_step(chain.dir_fd(), &cname, false, &display)?;

        let data = match stat_at_raw(env_fd.as_fd(), DATA_FILE) {
            Ok(stat) if stat.kind == EntryKind::Regular => stat.id,
            Ok(stat) => return Err(not_regular(&display.join("data.mdb"), stat.kind)),
            Err(error) => return Err(io_context(error, "stat data.mdb")),
        };
        let lock = match stat_at_raw(env_fd.as_fd(), LOCK_FILE) {
            Ok(stat) if stat.kind == EntryKind::Regular => Some(stat.id),
            Ok(stat) => return Err(not_regular(&display.join("lock.mdb"), stat.kind)),
            Err(error) if error.kind() == ErrorKind::NotFound => None,
            Err(error) => return Err(io_context(error, "stat lock.mdb")),
        };
        Ok(Self {
            ancestry: chain.ancestry(),
            env,
            data,
            lock,
        })
    }

    /// `(data, lock)` for [`revalidate_named_ancestry`], once `lock.mdb`
    /// exists.
    pub(crate) fn env_files(&self) -> Option<(FileId, FileId)> {
        self.lock.map(|lock| (self.data, lock))
    }
}

enum Bounded {
    Missing,
    Bytes(Vec<u8>),
    TooLarge,
}

/// The entry is checked with `fstatat` before it is opened, so a FIFO or
/// device is never opened, and checked again on the descriptor, so a swap in
/// between is caught.
fn read_regular_bounded(dir: BorrowedFd<'_>, name: &CStr, max: usize) -> Result<Bounded> {
    let display = || name.to_string_lossy().into_owned();
    let before = match stat_at_raw(dir, name) {
        Ok(stat) => stat,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Bounded::Missing),
        Err(error) => return Err(io_context(error, &format!("stat {}", display()))),
    };
    if before.kind != EntryKind::Regular {
        return Err(not_regular(Path::new(&display()), before.kind));
    }
    let fd = match open_at(
        dir,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) {
        Ok(fd) => fd,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Bounded::Missing),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(not_regular(Path::new(&display()), EntryKind::Symlink))
        }
        Err(error) => return Err(io_context(error, &format!("open {}", display()))),
    };
    let after = fstat_fd(fd.as_fd()).map_err(|error| io_context(error, "fstat"))?;
    if after != before {
        return Err(swapped(Path::new(&display())));
    }
    let mut bytes = Vec::new();
    File::from(fd)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_context(error, &format!("read {}", display())))?;
    if bytes.len() > max {
        return Ok(Bounded::TooLarge);
    }
    Ok(Bounded::Bytes(bytes))
}

fn remove_entry_at(dir: BorrowedFd<'_>, name: &CStr, depth: usize) -> Result<()> {
    let display = || name.to_string_lossy().into_owned();
    let stat = match stat_at_raw(dir, name) {
        Ok(stat) => stat,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_context(error, &format!("stat {}", display()))),
    };
    if stat.kind != EntryKind::Directory {
        return unlink_at(dir, name, 0);
    }
    if depth >= MAX_REMOVE_DEPTH {
        return Err(BlocklistError::Containment(format!(
            "refusing to remove {}: deeper than {MAX_REMOVE_DEPTH} levels",
            display()
        )));
    }
    let sub = open_at(
        dir,
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .map_err(|error| match error.raw_os_error() {
        Some(libc::ELOOP) | Some(libc::ENOTDIR) => swapped(Path::new(&display())),
        _ => io_context(error, &format!("open {}", display())),
    })?;
    if fstat_fd(sub.as_fd())
        .map_err(|error| io_context(error, "fstat"))?
        .id
        != stat.id
    {
        return Err(swapped(Path::new(&display())));
    }
    for child in list_dir(sub.as_fd())? {
        remove_entry_at(sub.as_fd(), &child, depth + 1)?;
    }
    unlink_at(dir, name, libc::AT_REMOVEDIR)
}

/// Names in a directory, read through a duplicate of its descriptor. An entry
/// missed by `readdir` makes the caller's final `AT_REMOVEDIR` fail with
/// `ENOTEMPTY` rather than pass silently.
fn list_dir(dir: BorrowedFd<'_>) -> Result<Vec<CString>> {
    let dup = dir
        .try_clone_to_owned()
        .map_err(|error| io_context(error, "dup directory"))?;
    let raw = dup.into_raw_fd();
    // SAFETY: `raw` is a descriptor this function owns. On success `fdopendir`
    // takes it over and `closedir` below closes it.
    let stream = unsafe { libc::fdopendir(raw) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so `raw` is still owned here.
        drop(unsafe { OwnedFd::from_raw_fd(raw) });
        return Err(io_context(error, "open directory stream"));
    }
    let mut names = Vec::new();
    loop {
        // SAFETY: `stream` is a live directory stream owned by this loop.
        let entry = unsafe { libc::readdir(stream) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `readdir` returned a valid entry whose `d_name` is
        // NUL-terminated and lives until the next `readdir` on `stream`.
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = name.to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(name.to_owned());
        }
    }
    // SAFETY: `stream` came from `fdopendir` and is closed exactly once.
    unsafe { libc::closedir(stream) };
    Ok(names)
}

fn open_dir_step(
    dir: BorrowedFd<'_>,
    name: &CStr,
    create: bool,
    display: &Path,
) -> Result<(OwnedFd, FileId)> {
    if create {
        // SAFETY: `name` is NUL-terminated and `dir` is an open descriptor.
        let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), DIR_MODE) };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EEXIST) {
                return Err(classify_dir_open(error, display));
            }
        }
    }
    let fd = open_at(
        dir,
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .map_err(|error| classify_dir_open(error, display))?;
    let stat = fstat_fd(fd.as_fd()).map_err(|error| io_context(error, "fstat"))?;
    if stat.kind != EntryKind::Directory {
        return Err(not_regular_dir(display, stat.kind));
    }
    Ok((fd, stat.id))
}

fn expect_entry(
    dir: BorrowedFd<'_>,
    name: &CStr,
    kind: EntryKind,
    id: FileId,
    display: &Path,
) -> Result<()> {
    match stat_at_raw(dir, name) {
        Ok(stat) if stat.kind == kind && stat.id == id => Ok(()),
        Ok(stat) if stat.kind != kind => Err(BlocklistError::Containment(format!(
            "{} is now a {:?}, expected {:?}",
            display.display(),
            stat.kind,
            kind
        ))),
        Ok(_) => Err(swapped(display)),
        Err(error) if error.kind() == ErrorKind::NotFound => Err(BlocklistError::Containment(
            format!("{} left the trusted blocklists tree", display.display()),
        )),
        Err(error) => Err(io_context(error, &format!("stat {}", display.display()))),
    }
}

fn entry_name(name: &OsStr) -> Result<CString> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(BlocklistError::Containment(format!(
            "'{}' is not a single path component",
            name.to_string_lossy()
        )));
    }
    CString::new(bytes).map_err(|_| {
        BlocklistError::Containment(format!("'{}' holds a NUL byte", name.to_string_lossy()))
    })
}

fn classify_dir_open(error: std::io::Error, display: &Path) -> BlocklistError {
    match error.raw_os_error() {
        Some(libc::ELOOP) | Some(libc::ENOTDIR) => BlocklistError::Containment(format!(
            "{} is a symlink or not a directory",
            display.display()
        )),
        _ => io_context(error, &format!("open {}", display.display())),
    }
}

fn vanished_as_containment(error: BlocklistError, display: &Path) -> BlocklistError {
    match error {
        BlocklistError::Io(io) if io.kind() == ErrorKind::NotFound => BlocklistError::Containment(
            format!("{} left the trusted blocklists tree", display.display()),
        ),
        other => other,
    }
}

fn swapped(display: &Path) -> BlocklistError {
    BlocklistError::Containment(format!("{} was replaced while in use", display.display()))
}

fn not_regular(display: &Path, kind: EntryKind) -> BlocklistError {
    BlocklistError::Containment(format!(
        "{} is a {:?}, not a regular file",
        display.display(),
        kind
    ))
}

fn not_regular_dir(display: &Path, kind: EntryKind) -> BlocklistError {
    BlocklistError::Containment(format!(
        "{} is a {:?}, not a directory",
        display.display(),
        kind
    ))
}

/// Keeps the `ErrorKind` (callers branch on `NotFound`) and adds what failed.
fn io_context(error: std::io::Error, what: &str) -> BlocklistError {
    BlocklistError::Io(std::io::Error::new(
        error.kind(),
        format!("{what}: {error}"),
    ))
}

fn open_at(
    dir: BorrowedFd<'_>,
    name: &CStr,
    flags: libc::c_int,
    mode: libc::c_uint,
) -> std::io::Result<OwnedFd> {
    // SAFETY: `name` is NUL-terminated and `dir` is an open descriptor.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `openat` returned a fresh descriptor that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn create_new_file_raw(dir: BorrowedFd<'_>, name: &CStr) -> std::io::Result<File> {
    open_at(
        dir,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        FILE_MODE,
    )
    .map(File::from)
}

fn stat_at_raw(dir: BorrowedFd<'_>, name: &CStr) -> std::io::Result<EntryStat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` is writable for one `stat` and `name` is NUL-terminated.
    let rc = unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded and filled `st`.
    Ok(EntryStat::from_stat(unsafe { st.assume_init_ref() }))
}

fn fstat_fd(fd: BorrowedFd<'_>) -> std::io::Result<EntryStat> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `st` is writable for one `stat` and `fd` is open.
    let rc = unsafe { libc::fstat(fd.as_raw_fd(), st.as_mut_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fstat` succeeded and filled `st`.
    Ok(EntryStat::from_stat(unsafe { st.assume_init_ref() }))
}

fn unlink_at(dir: BorrowedFd<'_>, name: &CStr, flags: libc::c_int) -> Result<()> {
    // SAFETY: `name` is NUL-terminated and `dir` is an open descriptor.
    let rc = unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == ErrorKind::NotFound {
            return Ok(());
        }
        return Err(io_context(
            error,
            &format!("remove {}", name.to_string_lossy()),
        ));
    }
    Ok(())
}

fn rename_raw(dir: BorrowedFd<'_>, from: &CStr, to: &CStr) -> std::io::Result<()> {
    // SAFETY: both names are NUL-terminated and `dir` is an open descriptor.
    let rc =
        unsafe { libc::renameat(dir.as_raw_fd(), from.as_ptr(), dir.as_raw_fd(), to.as_ptr()) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn sync_dir_raw(dir: BorrowedFd<'_>) -> std::io::Result<()> {
    File::from(dir.try_clone_to_owned()?).sync_all()
}

#[cfg(test)]
mod tests {
    use super::test_support::{file_id, mkfifo, within_two_seconds};
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    fn trusted_root(temp: &TempDir) -> (PathBuf, VerifiedDirChain) {
        let dir = temp.path().join("blocklists");
        let chain = open_trusted_blocklists_root(&dir, true).unwrap();
        (dir, chain)
    }

    fn assert_containment<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(BlocklistError::Containment(_)) => {}
            other => panic!("expected Containment, got {other:?}"),
        }
    }

    fn assert_not_found<T: std::fmt::Debug>(result: Result<T>) {
        match result {
            Err(BlocklistError::Io(error)) if error.kind() == ErrorKind::NotFound => {}
            other => panic!("expected NotFound, got {other:?}"),
        }
    }

    // open_trusted_blocklists_root

    #[test]
    fn root_is_created_with_owner_only_mode_when_missing() {
        let temp = TempDir::new().unwrap();
        let (dir, chain) = trusted_root(&temp);

        assert!(dir.is_dir());
        assert_eq!(chain.ancestry(), vec![file_id(&dir)]);
        assert_eq!(chain.dir_id(), file_id(&dir));
        assert_eq!(chain.path(), dir);
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }

    #[test]
    fn missing_root_without_create_is_not_found() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");

        assert_not_found(open_trusted_blocklists_root(&dir, false));
        assert!(!dir.exists());
    }

    #[test]
    fn symlinked_root_is_refused_and_its_target_untouched() {
        let temp = TempDir::new().unwrap();
        let external = temp.path().join("external");
        std::fs::create_dir(&external).unwrap();
        let dir = temp.path().join("blocklists");
        symlink(&external, &dir).unwrap();

        assert_containment(open_trusted_blocklists_root(&dir, false));
        assert_containment(open_trusted_blocklists_root(&dir, true));
        assert_eq!(std::fs::read_dir(&external).unwrap().count(), 0);
    }

    #[test]
    fn dangling_symlink_root_is_refused_without_creating_its_target() {
        let temp = TempDir::new().unwrap();
        let external = temp.path().join("external");
        let dir = temp.path().join("blocklists");
        symlink(&external, &dir).unwrap();

        assert_containment(open_trusted_blocklists_root(&dir, true));
        assert!(!external.exists());
    }

    #[test]
    fn regular_file_root_is_refused() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::write(&dir, b"file").unwrap();

        assert_containment(open_trusted_blocklists_root(&dir, true));
    }

    #[test]
    fn root_path_must_end_in_a_plain_name() {
        let temp = TempDir::new().unwrap();

        assert_containment(open_trusted_blocklists_root(
            &temp.path().join("blocklists/.."),
            true,
        ));
        assert_containment(open_trusted_blocklists_root(Path::new("/"), true));
    }

    // VerifiedDirChain::descend

    #[test]
    fn descend_creates_and_records_each_component() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);

        let chain = root.descend(Path::new("a/b"), true).unwrap();

        assert_eq!(chain.path(), dir.join("a/b"));
        assert_eq!(
            chain.ancestry(),
            vec![
                file_id(&dir),
                file_id(&dir.join("a")),
                file_id(&dir.join("a/b"))
            ]
        );
        assert_eq!(root.ancestry().len(), 1);
    }

    #[test]
    fn descend_without_create_reports_missing_component() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);

        assert_not_found(root.descend(Path::new("missing"), false));
        assert!(!dir.join("missing").exists());
    }

    #[test]
    fn descend_refuses_symlinked_component_and_leaves_target_untouched() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let external = temp.path().join("external");
        std::fs::create_dir(&external).unwrap();
        symlink(&external, dir.join("sub")).unwrap();

        assert_containment(root.descend(Path::new("sub"), false));
        assert_containment(root.descend(Path::new("sub/inner"), true));
        assert_eq!(std::fs::read_dir(&external).unwrap().count(), 0);
    }

    #[test]
    fn descend_refuses_non_plain_components() {
        let temp = TempDir::new().unwrap();
        let (_dir, root) = trusted_root(&temp);

        assert_containment(root.descend(Path::new("../escape"), true));
        assert_containment(root.descend(Path::new("/abs"), true));
        assert_containment(root.descend(Path::new("a/../b"), true));
        assert!(!temp.path().join("escape").exists());
    }

    #[test]
    fn descend_refuses_fifo_component_without_blocking() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        mkfifo(&dir.join("pipe"));

        let result = within_two_seconds(move || root.descend(Path::new("pipe"), true));
        assert_containment(result);
    }

    // revalidate_named_ancestry

    #[test]
    fn revalidate_accepts_an_untouched_chain_leaf_and_env() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let chain = root.descend(Path::new("sub"), true).unwrap();
        let env = dir.join("sub/env.db");
        std::fs::create_dir(&env).unwrap();
        std::fs::write(env.join("data.mdb"), b"d").unwrap();
        std::fs::write(env.join("lock.mdb"), b"l").unwrap();

        revalidate_named_ancestry(&chain, None, None).unwrap();
        revalidate_named_ancestry(
            &chain,
            Some((OsStr::new("env.db"), file_id(&env))),
            Some((
                file_id(&env.join("data.mdb")),
                file_id(&env.join("lock.mdb")),
            )),
        )
        .unwrap();
    }

    #[test]
    fn revalidate_detects_root_replaced_by_a_fresh_directory() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        std::fs::rename(&dir, temp.path().join("moved")).unwrap();
        std::fs::create_dir(&dir).unwrap();

        assert_containment(revalidate_named_ancestry(&root, None, None));
    }

    #[test]
    fn revalidate_detects_root_moved_out_and_symlinked_back() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let moved = temp.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();
        symlink(&moved, &dir).unwrap();

        assert_containment(revalidate_named_ancestry(&root, None, None));
    }

    #[test]
    fn revalidate_detects_intermediate_directory_swapped() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let chain = root.descend(Path::new("a/b"), true).unwrap();
        std::fs::rename(dir.join("a"), dir.join("a.old")).unwrap();
        std::fs::create_dir_all(dir.join("a/b")).unwrap();

        assert_containment(revalidate_named_ancestry(&chain, None, None));
    }

    #[test]
    fn revalidate_detects_directory_moved_out_of_the_root() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let chain = root.descend(Path::new("sub"), true).unwrap();
        std::fs::rename(dir.join("sub"), temp.path().join("outside")).unwrap();

        assert_containment(revalidate_named_ancestry(&chain, None, None));
    }

    #[test]
    fn revalidate_detects_leaf_swapped_after_open() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let env = dir.join("env.db");
        std::fs::create_dir(&env).unwrap();
        let recorded = file_id(&env);
        std::fs::rename(&env, dir.join("env.old")).unwrap();
        std::fs::create_dir(&env).unwrap();

        assert_containment(revalidate_named_ancestry(
            &root,
            Some((OsStr::new("env.db"), recorded)),
            None,
        ));

        std::fs::remove_dir(&env).unwrap();
        symlink(dir.join("env.old"), &env).unwrap();
        assert_containment(revalidate_named_ancestry(
            &root,
            Some((OsStr::new("env.db"), recorded)),
            None,
        ));
    }

    #[test]
    fn revalidate_detects_env_file_replaced_by_symlink_to_itself() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let env = dir.join("env.db");
        std::fs::create_dir(&env).unwrap();
        std::fs::write(env.join("data.mdb"), b"d").unwrap();
        std::fs::write(env.join("lock.mdb"), b"l").unwrap();
        let ids = (
            file_id(&env.join("data.mdb")),
            file_id(&env.join("lock.mdb")),
        );
        let leaf = Some((OsStr::new("env.db"), file_id(&env)));
        std::fs::rename(env.join("data.mdb"), temp.path().join("data.mdb")).unwrap();
        symlink(temp.path().join("data.mdb"), env.join("data.mdb")).unwrap();

        assert_containment(revalidate_named_ancestry(&root, leaf, Some(ids)));
    }

    #[test]
    fn revalidate_detects_replaced_lock_file_in_chain_directory() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let chain = root.descend(Path::new("env.db"), true).unwrap();
        let env = dir.join("env.db");
        std::fs::write(env.join("data.mdb"), b"d").unwrap();
        std::fs::write(env.join("lock.mdb"), b"l").unwrap();
        let ids = (
            file_id(&env.join("data.mdb")),
            file_id(&env.join("lock.mdb")),
        );
        revalidate_named_ancestry(&chain, None, Some(ids)).unwrap();
        std::fs::remove_file(env.join("lock.mdb")).unwrap();
        std::fs::write(env.join("lock.mdb"), b"l").unwrap();

        assert_containment(revalidate_named_ancestry(&chain, None, Some(ids)));
    }

    // remove_tree_at

    #[test]
    fn remove_tree_at_removes_nested_tree_and_is_idempotent() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let env = dir.join("env.db");
        std::fs::create_dir_all(env.join("nested")).unwrap();
        std::fs::write(env.join("data.mdb"), b"d").unwrap();
        std::fs::write(env.join("nested/file"), b"f").unwrap();
        mkfifo(&env.join("pipe"));

        remove_tree_at(root.dir_fd(), OsStr::new("env.db")).unwrap();
        assert!(!env.exists());
        remove_tree_at(root.dir_fd(), OsStr::new("env.db")).unwrap();
    }

    #[test]
    fn remove_tree_at_unlinks_symlink_entry_without_touching_target() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let external = temp.path().join("external");
        std::fs::create_dir(&external).unwrap();
        std::fs::write(external.join("sentinel"), b"keep").unwrap();
        symlink(&external, dir.join("env.db")).unwrap();

        remove_tree_at(root.dir_fd(), OsStr::new("env.db")).unwrap();

        assert!(std::fs::symlink_metadata(dir.join("env.db")).is_err());
        assert_eq!(std::fs::read(external.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn remove_tree_at_does_not_descend_into_symlinks_inside_the_tree() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let external = temp.path().join("external");
        std::fs::create_dir(&external).unwrap();
        std::fs::write(external.join("sentinel"), b"keep").unwrap();
        std::fs::create_dir(dir.join("env.db")).unwrap();
        symlink(&external, dir.join("env.db/link")).unwrap();

        remove_tree_at(root.dir_fd(), OsStr::new("env.db")).unwrap();

        assert!(!dir.join("env.db").exists());
        assert_eq!(std::fs::read(external.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn remove_tree_at_stays_on_the_held_directory_when_its_path_is_redirected() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let chain = root.descend(Path::new("sub"), true).unwrap();
        std::fs::create_dir(dir.join("sub/victim.db")).unwrap();
        let external = temp.path().join("external");
        std::fs::create_dir_all(external.join("victim.db")).unwrap();
        std::fs::write(external.join("victim.db/sentinel"), b"keep").unwrap();
        std::fs::rename(dir.join("sub"), temp.path().join("moved")).unwrap();
        symlink(&external, dir.join("sub")).unwrap();

        remove_tree_at(chain.dir_fd(), OsStr::new("victim.db")).unwrap();

        assert_eq!(
            std::fs::read(external.join("victim.db/sentinel")).unwrap(),
            b"keep"
        );
        assert!(!temp.path().join("moved/victim.db").exists());
    }

    #[test]
    fn remove_tree_at_refuses_names_that_are_not_one_component() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        std::fs::create_dir(temp.path().join("sibling")).unwrap();

        assert_containment(remove_tree_at(root.dir_fd(), OsStr::new("..")));
        assert_containment(remove_tree_at(root.dir_fd(), OsStr::new("../sibling")));
        assert_containment(remove_tree_at(root.dir_fd(), OsStr::new("")));
        assert!(temp.path().join("sibling").exists());
        assert!(dir.exists());
    }

    // write_file_atomic_under_dir

    #[test]
    fn atomic_write_creates_owner_only_file_and_replaces_existing() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);

        write_file_atomic_under_dir(&root, OsStr::new(".current"), b"first").unwrap();
        write_file_atomic_under_dir(&root, OsStr::new(".current"), b"second").unwrap();

        assert_eq!(std::fs::read(dir.join(".current")).unwrap(), b"second");
        let mode = std::fs::metadata(dir.join(".current"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0);
        assert!(!dir.join(".current.tmp").exists());
    }

    #[test]
    fn atomic_write_leaves_target_of_planted_temp_symlink_untouched() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        symlink(&victim, dir.join(".current.tmp")).unwrap();
        symlink(&victim, dir.join(".info.tmp")).unwrap();

        write_file_atomic_under_dir(&root, OsStr::new(".current"), b"pointer").unwrap();
        write_file_atomic_under_dir(&root, OsStr::new(".info"), b"{}").unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert_eq!(std::fs::read(dir.join(".current")).unwrap(), b"pointer");
        assert_eq!(std::fs::read(dir.join(".info")).unwrap(), b"{}");
    }

    #[test]
    fn atomic_write_replaces_symlink_at_destination_without_writing_through() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        symlink(&victim, dir.join(".info")).unwrap();

        write_file_atomic_under_dir(&root, OsStr::new(".info"), b"{}").unwrap();

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert!(std::fs::symlink_metadata(dir.join(".info"))
            .unwrap()
            .file_type()
            .is_file());
    }

    #[test]
    fn atomic_write_refuses_a_directory_moved_out_of_the_root() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let chain = root.descend(Path::new("base.db"), true).unwrap();
        let external = temp.path().join("external");
        std::fs::create_dir(&external).unwrap();
        std::fs::rename(dir.join("base.db"), temp.path().join("moved")).unwrap();
        symlink(&external, dir.join("base.db")).unwrap();

        assert_containment(write_file_atomic_under_dir(
            &chain,
            OsStr::new(".current"),
            b"pointer",
        ));
        assert_eq!(std::fs::read_dir(&external).unwrap().count(), 0);
        assert!(!temp.path().join("moved/.current").exists());
    }

    #[test]
    fn create_new_file_at_refuses_existing_symlink() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        symlink(&victim, dir.join("list.partial")).unwrap();

        assert!(create_new_file_at(root.dir_fd(), OsStr::new("list.partial")).is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
    }

    #[test]
    fn rename_entry_at_replaces_symlink_destination_without_following_it() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let victim = temp.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("sentinel"), b"keep").unwrap();
        std::fs::write(dir.join("list.partial"), b"new").unwrap();
        symlink(&victim, dir.join("list.txt")).unwrap();

        rename_entry_at(
            root.dir_fd(),
            OsStr::new("list.partial"),
            OsStr::new("list.txt"),
        )
        .unwrap();
        sync_dir_fd(root.dir_fd()).unwrap();

        assert_eq!(std::fs::read(dir.join("list.txt")).unwrap(), b"new");
        assert_eq!(std::fs::read(victim.join("sentinel")).unwrap(), b"keep");
    }

    // Bounded readers

    #[test]
    fn metadata_reader_reads_regular_file_up_to_the_ceiling() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);

        assert_eq!(
            read_metadata_bounded_nonblocking(root.dir_fd()).unwrap(),
            None
        );

        std::fs::write(dir.join(".info"), vec![b'x'; INFO_MAX_BYTES]).unwrap();
        assert_eq!(
            read_metadata_bounded_nonblocking(root.dir_fd())
                .unwrap()
                .map(|bytes| bytes.len()),
            Some(INFO_MAX_BYTES)
        );

        std::fs::write(dir.join(".info"), vec![b'x'; INFO_MAX_BYTES + 1]).unwrap();
        assert!(matches!(
            read_metadata_bounded_nonblocking(root.dir_fd()),
            Err(BlocklistError::Validation(_))
        ));
    }

    #[test]
    fn metadata_reader_refuses_symlink_without_reading_target() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let external = temp.path().join("external.json");
        std::fs::write(&external, b"{}").unwrap();
        symlink(&external, dir.join(".info")).unwrap();

        assert_containment(read_metadata_bounded_nonblocking(root.dir_fd()));
    }

    #[test]
    fn metadata_reader_refuses_fifo_without_blocking() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        mkfifo(&dir.join(".info"));

        let result = within_two_seconds(move || read_metadata_bounded_nonblocking(root.dir_fd()));
        assert_containment(result);
    }

    #[test]
    fn pointer_reader_distinguishes_pending_legacy_and_pointer() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);

        assert_eq!(
            read_pointer_bounded_nonblocking(root.dir_fd()).unwrap(),
            PointerRead::PendingMissing
        );

        std::fs::write(dir.join("data.mdb"), b"d").unwrap();
        assert_eq!(
            read_pointer_bounded_nonblocking(root.dir_fd()).unwrap(),
            PointerRead::Legacy
        );

        std::fs::write(dir.join(".current"), b"base.0123.db\n").unwrap();
        assert_eq!(
            read_pointer_bounded_nonblocking(root.dir_fd()).unwrap(),
            PointerRead::Pointer("base.0123.db".into())
        );
    }

    #[test]
    fn pointer_reader_refuses_symlinked_pointer_without_reading_target() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let external = temp.path().join("pointer");
        std::fs::write(&external, b"base.0123456789abcdef0123456789abcdef.db").unwrap();
        symlink(&external, dir.join(".current")).unwrap();

        assert_containment(read_pointer_bounded_nonblocking(root.dir_fd()));
    }

    #[test]
    fn pointer_reader_refuses_dangling_symlinked_pointer() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        symlink(temp.path().join("missing"), dir.join(".current")).unwrap();

        assert_containment(read_pointer_bounded_nonblocking(root.dir_fd()));
        assert_eq!(
            std::fs::read_link(dir.join(".current")).unwrap(),
            temp.path().join("missing")
        );
    }

    #[test]
    fn pointer_reader_refuses_fifo_pointer_and_fifo_data_without_blocking() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        mkfifo(&dir.join("data.mdb"));
        let data_root = root.clone();
        assert_containment(within_two_seconds(move || {
            read_pointer_bounded_nonblocking(data_root.dir_fd())
        }));

        mkfifo(&dir.join(".current"));
        assert_containment(within_two_seconds(move || {
            read_pointer_bounded_nonblocking(root.dir_fd())
        }));
    }

    #[test]
    fn pointer_reader_refuses_symlinked_legacy_data_file() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let external = temp.path().join("data.mdb");
        std::fs::write(&external, b"d").unwrap();
        symlink(&external, dir.join("data.mdb")).unwrap();

        assert_containment(read_pointer_bounded_nonblocking(root.dir_fd()));
    }

    #[test]
    fn pointer_reader_enforces_the_size_ceiling() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);

        std::fs::write(dir.join(".current"), vec![b'a'; POINTER_MAX_BYTES]).unwrap();
        assert!(matches!(
            read_pointer_bounded_nonblocking(root.dir_fd()).unwrap(),
            PointerRead::Pointer(text) if text.len() == POINTER_MAX_BYTES
        ));

        std::fs::write(dir.join(".current"), vec![b'a'; POINTER_MAX_BYTES + 1]).unwrap();
        assert_containment(read_pointer_bounded_nonblocking(root.dir_fd()));
    }

    #[test]
    fn pointer_reader_reports_non_utf8_as_invalid_name() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        std::fs::write(dir.join(".current"), [0xff, 0xfe]).unwrap();

        assert!(matches!(
            read_pointer_bounded_nonblocking(root.dir_fd()),
            Err(BlocklistError::InvalidPointerName(_))
        ));
    }

    // Identity helpers

    #[test]
    fn env_identity_reads_ids_without_lock_file_and_with_it() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let env = dir.join("env.db");
        std::fs::create_dir(&env).unwrap();
        std::fs::write(env.join("data.mdb"), b"d").unwrap();

        let fresh = VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")).unwrap();
        assert_eq!(fresh.ancestry, vec![file_id(&dir)]);
        assert_eq!(fresh.env, file_id(&env));
        assert_eq!(fresh.data, file_id(&env.join("data.mdb")));
        assert_eq!(fresh.lock, None);
        assert_eq!(fresh.env_files(), None);

        std::fs::write(env.join("lock.mdb"), b"l").unwrap();
        let opened = VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")).unwrap();
        assert_eq!(opened.lock, Some(file_id(&env.join("lock.mdb"))));
        assert_eq!(
            VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")).unwrap(),
            opened
        );
        revalidate_named_ancestry(
            &root,
            Some((OsStr::new("env.db"), opened.env)),
            opened.env_files(),
        )
        .unwrap();
    }

    #[test]
    fn env_identity_changes_when_data_file_is_replaced() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let env = dir.join("env.db");
        std::fs::create_dir(&env).unwrap();
        std::fs::write(env.join("data.mdb"), b"d").unwrap();
        let before = VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")).unwrap();
        std::fs::write(env.join("data.new"), b"d").unwrap();
        std::fs::rename(env.join("data.new"), env.join("data.mdb")).unwrap();

        let after = VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")).unwrap();
        assert_ne!(after, before);
    }

    #[test]
    fn env_identity_refuses_fifo_env_files_without_opening_them() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let env = dir.join("env.db");
        std::fs::create_dir(&env).unwrap();
        mkfifo(&env.join("data.mdb"));
        let data_root = root.clone();
        assert_containment(within_two_seconds(move || {
            VerifiedEnvIdentity::capture(&data_root, OsStr::new("env.db"))
        }));

        std::fs::remove_file(env.join("data.mdb")).unwrap();
        std::fs::write(env.join("data.mdb"), b"d").unwrap();
        mkfifo(&env.join("lock.mdb"));
        assert_containment(within_two_seconds(move || {
            VerifiedEnvIdentity::capture(&root, OsStr::new("env.db"))
        }));
    }

    #[test]
    fn env_identity_refuses_symlinked_env_or_data_file() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        let external = temp.path().join("external.db");
        std::fs::create_dir(&external).unwrap();
        std::fs::write(external.join("data.mdb"), b"d").unwrap();
        symlink(&external, dir.join("env.db")).unwrap();
        assert_containment(VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")));

        std::fs::remove_file(dir.join("env.db")).unwrap();
        std::fs::create_dir(dir.join("env.db")).unwrap();
        symlink(external.join("data.mdb"), dir.join("env.db/data.mdb")).unwrap();
        assert_containment(VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")));
    }

    #[test]
    fn env_identity_reports_missing_env_as_not_found() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        assert_not_found(VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")));

        std::fs::create_dir(dir.join("env.db")).unwrap();
        assert_not_found(VerifiedEnvIdentity::capture(&root, OsStr::new("env.db")));
    }

    #[test]
    fn stat_at_nofollow_reports_symlink_kind() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = trusted_root(&temp);
        symlink(temp.path(), dir.join("link")).unwrap();

        let stat = stat_at_nofollow(root.dir_fd(), OsStr::new("link"))
            .unwrap()
            .unwrap();
        assert_eq!(stat.kind, EntryKind::Symlink);
        assert_eq!(stat.id, file_id(&dir.join("link")));
        assert_eq!(
            stat_at_nofollow(root.dir_fd(), OsStr::new("none")).unwrap(),
            None
        );
    }
}
