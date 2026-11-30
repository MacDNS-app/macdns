// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Stable base directories (`name.db`) and the content-versioned LMDB envs
//! their `.current` pointers name (`name.<digest>.db`), both inside one
//! directory of the trusted `blocklists/` tree.
//!
//! Every function takes the [`VerifiedDirChain`] of that directory and works
//! through its descriptor, so a symlink or a swapped directory is
//! `Containment` and never redirects a read, delete or write.

use super::containment::{
    read_pointer_bounded_nonblocking, remove_empty_dir_at, remove_tree_at,
    revalidate_named_ancestry, stat_at_nofollow, write_file_atomic_under_dir, EntryKind,
    PointerRead, VerifiedDirChain,
};
use super::{BlocklistError, Result};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

const CURRENT_POINTER: &str = ".current";

/// `name.db` and `digest` give `name.<digest>.db`.
pub(crate) fn versioned_db_name(base_name: &OsStr, digest: &str) -> OsString {
    let file_name = base_name.to_str().unwrap_or("blocklist.db");
    let stem = file_name.strip_suffix(".db").unwrap_or(file_name);
    OsString::from(format!("{stem}.{digest}.db"))
}

/// True when `base_name/.current` names the valid version for `digest`.
pub(crate) fn current_db_matches_in(
    dir: &VerifiedDirChain,
    base_name: &OsStr,
    digest: &str,
) -> bool {
    let expected = dir.path().join(versioned_db_name(base_name, digest));
    matches!(
        resolve_existing_current_db_path_strict(dir, base_name),
        Ok(Some(resolved)) if resolved == expected
    )
}

/// Live selection: the env a base resolves to, or the base path itself when
/// nothing is published under it yet.
pub(crate) fn resolve_current_db_path_strict(
    dir: &VerifiedDirChain,
    base_name: &OsStr,
) -> Result<PathBuf> {
    Ok(resolve_existing_current_db_path_strict(dir, base_name)?
        .unwrap_or_else(|| dir.path().join(base_name)))
}

/// Live selection. `Ok(None)` only for `PendingMissing`: no base directory,
/// or one with neither `.current` nor `data.mdb`. Any symlink, FIFO or
/// non-directory in the way is `Containment`, a pointer outside the grammar
/// is `Containment` or `InvalidPointerName` (see [`validated_pointer_target`]),
/// and a pointer whose target is missing or not a valid LMDB env is a hard
/// error. Nothing here repairs what it finds.
pub(crate) fn resolve_existing_current_db_path_strict(
    dir: &VerifiedDirChain,
    base_name: &OsStr,
) -> Result<Option<PathBuf>> {
    let base_path = dir.path().join(base_name);
    let Some(base_stat) = stat_at_nofollow(dir.dir_fd(), base_name)? else {
        return Ok(None);
    };
    if base_stat.kind != EntryKind::Directory {
        return Err(BlocklistError::Containment(format!(
            "blocklist base path {} is a {:?}, not a directory",
            base_path.display(),
            base_stat.kind
        )));
    }
    let base = dir.descend(Path::new(base_name), false)?;
    match read_pointer_bounded_nonblocking(base.dir_fd())? {
        PointerRead::PendingMissing => {
            log::warn!(
                "blocklist base path {} has no current pointer or data.mdb; treating as absent",
                base_path.display()
            );
            Ok(None)
        }
        PointerRead::Legacy => {
            validate_env_in(dir, base_name).map_err(|error| {
                with_context(
                    error,
                    format!(
                        "blocklist current pointer is missing and base path is not a valid LMDB env: {}",
                        base_path.display()
                    ),
                )
            })?;
            Ok(Some(base_path))
        }
        PointerRead::Pointer(pointer) => {
            let target = validated_pointer_target(base_name, &pointer)?;
            let target_path = dir.path().join(&target);
            validate_env_in(dir, &target).map_err(|error| {
                with_context(
                    error,
                    format!(
                        "blocklist current pointer for {} targets invalid LMDB path {}",
                        base_path.display(),
                        target_path.display()
                    ),
                )
            })?;
            Ok(Some(target_path))
        }
    }
}

/// Removes a retired base directory and the version its `.current` names. A
/// pointer whose validated target is already gone still lets the base go, so
/// a retry after a partial removal finishes. A base with neither pointer nor
/// `data.mdb` goes only when empty. Every removal is by descriptor after the
/// chain was revalidated by name.
pub(crate) fn remove_stable_db_and_current_version_in(
    dir: &VerifiedDirChain,
    base_name: &OsStr,
) -> Result<()> {
    let base_path = dir.path().join(base_name);
    let Some(base_stat) = stat_at_nofollow(dir.dir_fd(), base_name)? else {
        return Ok(());
    };
    if base_stat.kind != EntryKind::Directory {
        return Err(BlocklistError::Containment(format!(
            "retired blocklist path {} is a {:?}, not a directory",
            base_path.display(),
            base_stat.kind
        )));
    }
    let base = dir.descend(Path::new(base_name), false)?;
    let base_leaf = Some((base_name, base_stat.id));

    match read_pointer_bounded_nonblocking(base.dir_fd())? {
        PointerRead::Pointer(pointer) => {
            let target = validated_pointer_target(base_name, &pointer)?;
            match stat_at_nofollow(dir.dir_fd(), &target)? {
                None => {}
                Some(stat) if stat.kind == EntryKind::Directory => {
                    revalidate_named_ancestry(dir, base_leaf, None)?;
                    remove_tree_at(dir.dir_fd(), &target)?;
                }
                Some(stat) => {
                    return Err(BlocklistError::Containment(format!(
                        "retired blocklist version {} is a {:?}, not a directory",
                        dir.path().join(&target).display(),
                        stat.kind
                    )))
                }
            }
        }
        PointerRead::Legacy => {
            validate_env_in(dir, base_name).map_err(|error| {
                with_context(
                    error,
                    format!(
                        "retired blocklist path is not a valid LMDB env: {}",
                        base_path.display()
                    ),
                )
            })?;
        }
        PointerRead::PendingMissing => {
            revalidate_named_ancestry(dir, base_leaf, None)?;
            remove_empty_dir_at(dir.dir_fd(), base_name).map_err(|error| {
                with_context(
                    error,
                    format!(
                        "retired blocklist path is not a valid LMDB env: {}",
                        base_path.display()
                    ),
                )
            })?;
            return super::containment::sync_dir_fd(dir.dir_fd());
        }
    }

    revalidate_named_ancestry(dir, base_leaf, None)?;
    remove_tree_at(dir.dir_fd(), base_name)?;
    super::containment::sync_dir_fd(dir.dir_fd())
}

/// Points `base_name/.current` at `versioned_name`, creating the base
/// directory when missing. The pointer is written atomically by descriptor.
/// `dir` is revalidated before the base is made, so a directory that left
/// the trusted tree is `Containment` and gains nothing.
pub(crate) fn publish_current_db_path_in(
    dir: &VerifiedDirChain,
    base_name: &OsStr,
    versioned_name: &OsStr,
) -> Result<()> {
    revalidate_named_ancestry(dir, None, None)?;
    let base = dir.descend(Path::new(base_name), true)?;
    write_file_atomic_under_dir(
        &base,
        OsStr::new(CURRENT_POINTER),
        versioned_name.as_bytes(),
    )
}

/// Requires `env_name` inside `dir` to be a directory holding a regular
/// `data.mdb` (and a regular `lock.mdb` when present) that LMDB accepts. An
/// env this process holds open counts only while it is the one on disk, and
/// a swap during the check is `Containment` ([`crate::blocklist::verify_env_in`]).
/// A missing env or `data.mdb` is `Io` with `ErrorKind::NotFound`.
pub(crate) fn validate_env_in(dir: &VerifiedDirChain, env_name: &OsStr) -> Result<()> {
    crate::blocklist::verify_env_in(dir, env_name)
}

/// Revalidates `dir` by name, then removes `name` inside it by descriptor.
/// A directory that left the trusted tree is `Containment` and nothing is
/// removed.
pub(crate) fn remove_entry_verified(dir: &VerifiedDirChain, name: &OsStr) -> Result<()> {
    revalidate_named_ancestry(dir, None, None)?;
    remove_tree_at(dir.dir_fd(), name)
}

/// A `.current` pointer must be exactly `<base_stem>.<32-or-64-hex>.db`. A
/// pointer with more than one component, a `\` or a NUL, or one naming
/// another base's version (`<other_stem>.<hex>.db`), points outside what this
/// base owns and is `Containment`. Any other plain name is
/// `InvalidPointerName`.
pub(crate) fn validated_pointer_target(base_name: &OsStr, pointer: &str) -> Result<OsString> {
    if pointer.is_empty() {
        return Err(BlocklistError::InvalidPointerName(
            "blocklist current pointer is empty".into(),
        ));
    }
    let mut components = Path::new(pointer).components();
    let single_name = matches!(components.next(), Some(Component::Normal(_)))
        && components.next().is_none()
        && !pointer.contains(['/', '\\', '\0']);
    if !single_name {
        return Err(BlocklistError::Containment(format!(
            "blocklist current pointer must be a filename, got '{pointer}'"
        )));
    }
    let base_name = base_name.to_str().ok_or_else(|| {
        BlocklistError::Containment(format!(
            "blocklist base name {} is not UTF-8",
            base_name.to_string_lossy()
        ))
    })?;
    let base_stem = base_name.strip_suffix(".db").unwrap_or(base_name);
    match pointer
        .strip_suffix(".db")
        .and_then(|stem| stem.rsplit_once('.'))
    {
        Some((stem, digest)) if valid_content_digest(digest) => {
            if stem == base_stem {
                Ok(OsString::from(pointer))
            } else {
                Err(BlocklistError::Containment(format!(
                    "blocklist current pointer '{pointer}' does not match {base_stem}.<digest>.db"
                )))
            }
        }
        _ => Err(BlocklistError::InvalidPointerName(format!(
            "blocklist current pointer '{pointer}' does not match {base_stem}.<digest>.db"
        ))),
    }
}

/// Adds `context` to `error` and keeps the containment classes, which the
/// callers branch on.
pub(crate) fn with_context(error: BlocklistError, context: String) -> BlocklistError {
    match error {
        BlocklistError::Containment(message) => {
            BlocklistError::Containment(format!("{context}: {message}"))
        }
        BlocklistError::InvalidPointerName(message) => {
            BlocklistError::InvalidPointerName(format!("{context}: {message}"))
        }
        other => BlocklistError::Config(format!("{context}: {other}")),
    }
}

fn valid_content_digest(digest: &str) -> bool {
    matches!(digest.len(), 32 | 64) && digest.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lmdb::containment::open_trusted_blocklists_root;
    use crate::lmdb::containment::test_support::create_env;
    use tempfile::TempDir;

    const MD5: &str = "0123456789abcdef0123456789abcdef";
    const SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn versioned_db_name_keeps_stable_base_separate_from_live_env() {
        assert_eq!(
            versioned_db_name(OsStr::new("ads_tracking_multi.db"), MD5),
            OsString::from("ads_tracking_multi.0123456789abcdef0123456789abcdef.db")
        );
    }

    #[test]
    fn publication_writes_a_relative_pointer_that_matches_its_digest() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = OsStr::new("ads_tracking_multi.db");
        let versioned = versioned_db_name(base, SHA256);
        drop(create_env(dir.join(&versioned)).unwrap());

        publish_current_db_path_in(&root, base, &versioned).unwrap();

        assert_eq!(
            std::fs::read_to_string(dir.join("ads_tracking_multi.db/.current")).unwrap(),
            format!("ads_tracking_multi.{SHA256}.db")
        );
        assert!(current_db_matches_in(&root, base, SHA256));
    }

    #[test]
    fn current_db_matches_rejects_missing_or_stale_pointer() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = OsStr::new("ads_tracking_multi.db");
        std::fs::create_dir_all(dir.join(base)).unwrap();

        assert!(!current_db_matches_in(&root, base, MD5));

        std::fs::write(
            dir.join("ads_tracking_multi.db/.current"),
            format!("ads_tracking_multi.{MD5}.db"),
        )
        .unwrap();
        assert!(!current_db_matches_in(&root, base, MD5));
    }

    #[test]
    fn current_db_matches_rejects_invalid_versioned_lmdb() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = OsStr::new("ads_tracking_multi.db");
        let versioned = versioned_db_name(base, MD5);
        std::fs::create_dir_all(dir.join(&versioned)).unwrap();
        std::fs::write(dir.join(&versioned).join("data.mdb"), b"not lmdb").unwrap();
        publish_current_db_path_in(&root, base, &versioned).unwrap();

        assert!(!current_db_matches_in(&root, base, MD5));
    }

    #[test]
    fn strict_resolution_rejects_a_pointerless_base_that_is_not_a_valid_env() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);

        let corrupt = dir.join("corrupt.db");
        std::fs::create_dir_all(&corrupt).unwrap();
        std::fs::write(corrupt.join("data.mdb"), b"not lmdb").unwrap();
        assert!(resolve_existing_current_db_path_strict(&root, OsStr::new("corrupt.db")).is_err());

        std::fs::create_dir_all(dir.join("node.db/data.mdb")).unwrap();
        assert!(resolve_existing_current_db_path_strict(&root, OsStr::new("node.db")).is_err());

        std::fs::write(dir.join("file.db"), b"not an lmdb directory").unwrap();
        assert!(is_containment(&resolve_existing_current_db_path_strict(
            &root,
            OsStr::new("file.db")
        )));

        symlink(temp.path().join("missing-target"), dir.join("dangling.db")).unwrap();
        assert!(is_containment(&resolve_existing_current_db_path_strict(
            &root,
            OsStr::new("dangling.db")
        )));
    }

    #[test]
    fn strict_resolution_rejects_a_pointer_outside_its_grammar() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = OsStr::new("ads_tracking_multi.db");
        std::fs::create_dir_all(dir.join(base)).unwrap();
        let pointer = dir.join("ads_tracking_multi.db/.current");

        std::fs::write(&pointer, format!("../ads_tracking_multi.{MD5}.db")).unwrap();
        let err = resolve_current_db_path_strict(&root, base).unwrap_err();
        assert!(format!("{err:?}").contains("must be a filename"), "{err:?}");

        std::fs::write(&pointer, format!("other.{MD5}.db")).unwrap();
        let err = resolve_current_db_path_strict(&root, base).unwrap_err();
        assert!(format!("{err:?}").contains("does not match"), "{err:?}");
    }

    #[test]
    fn retirement_removes_pointer_and_target_and_is_idempotent() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = OsStr::new("malware_security_tif.db");
        let versioned = publish_version(&root, "malware_security_tif.db", SHA256);

        remove_stable_db_and_current_version_in(&root, base).unwrap();

        assert!(!dir.join(base).exists());
        assert!(!versioned.exists());
        remove_stable_db_and_current_version_in(&root, base).unwrap();
    }

    #[test]
    fn retirement_removes_a_legacy_env_and_an_empty_directory() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        drop(create_env(dir.join("legacy.db")).unwrap());
        std::fs::create_dir_all(dir.join("empty.db")).unwrap();

        remove_stable_db_and_current_version_in(&root, OsStr::new("legacy.db")).unwrap();
        remove_stable_db_and_current_version_in(&root, OsStr::new("empty.db")).unwrap();

        assert!(!dir.join("legacy.db").exists());
        assert!(!dir.join("empty.db").exists());
    }

    #[test]
    fn retirement_preserves_a_nonempty_invalid_directory() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let sentinel = dir.join("malware_security_tif.db/sentinel");
        std::fs::create_dir_all(dir.join("malware_security_tif.db")).unwrap();
        std::fs::write(&sentinel, b"keep").unwrap();

        assert!(remove_stable_db_and_current_version_in(
            &root,
            OsStr::new("malware_security_tif.db")
        )
        .is_err());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"keep");
    }

    #[test]
    fn retirement_rejects_a_traversal_pointer() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let sentinel = dir.join("external-sentinel");
        std::fs::create_dir_all(dir.join("malware_security_tif.db")).unwrap();
        std::fs::create_dir_all(&sentinel).unwrap();
        std::fs::write(
            dir.join("malware_security_tif.db/.current"),
            "../external-sentinel",
        )
        .unwrap();

        assert!(remove_stable_db_and_current_version_in(
            &root,
            OsStr::new("malware_security_tif.db")
        )
        .is_err());
        assert!(sentinel.exists());
    }

    // Descriptor-based core

    use crate::lmdb::containment::test_support::{
        file_id, is_containment, mkfifo, within_two_seconds,
    };
    use std::os::unix::fs::symlink;

    /// `temp/blocklists` as the trusted root, so `temp` itself is outside it.
    fn blocklists_root(temp: &TempDir) -> (PathBuf, VerifiedDirChain) {
        let dir = temp.path().join("blocklists");
        let chain = open_trusted_blocklists_root(&dir, true).unwrap();
        (dir, chain)
    }

    fn publish_version(dir: &VerifiedDirChain, base_name: &str, digest: &str) -> PathBuf {
        let versioned = dir
            .path()
            .join(versioned_db_name(OsStr::new(base_name), digest));
        drop(create_env(&versioned).unwrap());
        publish_current_db_path_in(dir, OsStr::new(base_name), versioned.file_name().unwrap())
            .unwrap();
        versioned
    }

    fn external_sentinel(temp: &TempDir) -> PathBuf {
        let external = temp.path().join("external");
        std::fs::create_dir_all(&external).unwrap();
        std::fs::write(external.join("sentinel"), b"keep").unwrap();
        external
    }

    #[test]
    fn strict_resolution_is_pending_for_a_fresh_root_and_an_empty_base() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = OsStr::new("ads_tracking_multi.db");

        assert_eq!(
            resolve_existing_current_db_path_strict(&root, base).unwrap(),
            None
        );
        assert_eq!(
            resolve_current_db_path_strict(&root, base).unwrap(),
            dir.join("ads_tracking_multi.db")
        );
        std::fs::create_dir(dir.join("ads_tracking_multi.db")).unwrap();
        assert_eq!(
            resolve_existing_current_db_path_strict(&root, base).unwrap(),
            None
        );
    }

    #[test]
    fn strict_resolution_accepts_a_published_version_and_a_legacy_env() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let versioned = publish_version(&root, "ads_tracking_multi.db", MD5);
        drop(
            crate::lmdb::containment::test_support::create_env(dir.join("malware_security_tif.db"))
                .unwrap(),
        );

        assert_eq!(
            resolve_existing_current_db_path_strict(&root, OsStr::new("ads_tracking_multi.db"))
                .unwrap(),
            Some(versioned)
        );
        assert_eq!(
            resolve_existing_current_db_path_strict(&root, OsStr::new("malware_security_tif.db"))
                .unwrap(),
            Some(dir.join("malware_security_tif.db"))
        );
    }

    /// Live selection never repairs: a `.current` symlink is `Containment`
    /// even when it dangles inside the tree.
    #[test]
    fn strict_resolution_refuses_a_dangling_in_tree_current_symlink() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = dir.join("ads_tracking_multi.db");
        std::fs::create_dir(&base).unwrap();
        symlink(dir.join("missing-pointer"), base.join(".current")).unwrap();

        assert!(is_containment(&resolve_existing_current_db_path_strict(
            &root,
            OsStr::new("ads_tracking_multi.db")
        )));
    }

    #[test]
    fn pointer_grammar_separates_containment_from_invalid_names() {
        let base = OsStr::new("malware_security_tif-1.db");
        let md5 = format!("other.{MD5}.db");

        assert!(is_containment(&validated_pointer_target(base, &md5)));
        assert!(is_containment(&validated_pointer_target(
            base,
            &format!("../malware_security_tif-1.{MD5}.db")
        )));
        assert!(is_containment(&validated_pointer_target(
            base,
            &format!("sub/malware_security_tif-1.{MD5}.db")
        )));
        assert!(is_containment(&validated_pointer_target(base, "/abs.db")));
        assert!(is_containment(&validated_pointer_target(
            base,
            "..\\evil.db"
        )));
        assert!(is_containment(&validated_pointer_target(
            base,
            &format!("malware_security_tif-1.{MD5}.db\0")
        )));
        assert!(is_containment(&validated_pointer_target(
            base,
            &format!("malware\\security_tif-1.{MD5}.db")
        )));
        for invalid in ["missing-version.db", "", "malware_security_tif-1.xyz.db"] {
            assert!(
                matches!(
                    validated_pointer_target(base, invalid),
                    Err(BlocklistError::InvalidPointerName(_))
                ),
                "{invalid}"
            );
        }
        assert_eq!(
            validated_pointer_target(base, &format!("malware_security_tif-1.{MD5}.db")).unwrap(),
            OsString::from(format!("malware_security_tif-1.{MD5}.db"))
        );
    }

    #[test]
    fn strict_resolution_refuses_symlinked_base_and_version_without_touching_targets() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let external = temp.path().join("external.db");
        drop(crate::lmdb::containment::test_support::create_env(&external).unwrap());
        let before = std::fs::read(external.join("data.mdb")).unwrap();

        symlink(&external, dir.join("ads_tracking_multi.db")).unwrap();
        assert!(is_containment(&resolve_existing_current_db_path_strict(
            &root,
            OsStr::new("ads_tracking_multi.db")
        )));

        let base = dir.join("misc_pro.db");
        std::fs::create_dir(&base).unwrap();
        let version = format!("misc_pro.{MD5}.db");
        std::fs::write(base.join(".current"), &version).unwrap();
        symlink(&external, dir.join(&version)).unwrap();
        assert!(is_containment(&resolve_existing_current_db_path_strict(
            &root,
            OsStr::new("misc_pro.db")
        )));
        assert_eq!(std::fs::read(external.join("data.mdb")).unwrap(), before);
    }

    #[test]
    fn strict_resolution_refuses_fifos_at_current_data_and_lock_without_blocking() {
        for fifo in [".current", "data.mdb", "lock.mdb"] {
            let temp = TempDir::new().unwrap();
            let (dir, root) = blocklists_root(&temp);
            let versioned = publish_version(&root, "ads_tracking_multi.db", MD5);
            let target = match fifo {
                ".current" => dir.join("ads_tracking_multi.db/.current"),
                name => versioned.join(name),
            };
            std::fs::remove_file(&target).unwrap();
            mkfifo(&target);

            let result = within_two_seconds(move || {
                resolve_existing_current_db_path_strict(&root, OsStr::new("ads_tracking_multi.db"))
            });
            assert!(is_containment(&result), "{fifo}: {result:?}");
        }
    }

    #[test]
    fn strict_resolution_fails_hard_on_a_missing_target_that_retirement_still_finishes() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let versioned = publish_version(&root, "malware_security_tif.db", MD5);
        std::fs::remove_dir_all(&versioned).unwrap();
        let base = OsStr::new("malware_security_tif.db");

        assert!(resolve_existing_current_db_path_strict(&root, base).is_err());
        remove_stable_db_and_current_version_in(&root, base).unwrap();
        assert!(!dir.join("malware_security_tif.db").exists());
    }

    #[test]
    fn retirement_refuses_a_symlinked_base_or_version_and_leaves_the_target_untouched() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let external = external_sentinel(&temp);

        symlink(&external, dir.join("malware_security_tif.db")).unwrap();
        assert!(is_containment(&remove_stable_db_and_current_version_in(
            &root,
            OsStr::new("malware_security_tif.db")
        )));
        assert!(std::fs::symlink_metadata(dir.join("malware_security_tif.db")).is_ok());

        let base = dir.join("misc_pro.db");
        std::fs::create_dir(&base).unwrap();
        let version = format!("misc_pro.{MD5}.db");
        std::fs::write(base.join(".current"), &version).unwrap();
        symlink(&external, dir.join(&version)).unwrap();
        assert!(is_containment(&remove_stable_db_and_current_version_in(
            &root,
            OsStr::new("misc_pro.db")
        )));
        assert!(base.join(".current").exists());
        assert_eq!(std::fs::read(external.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn retirement_refuses_a_symlinked_blocklists_root() {
        let temp = TempDir::new().unwrap();
        let external = external_sentinel(&temp);
        std::fs::create_dir(external.join("malware_security_tif.db")).unwrap();
        let dir = temp.path().join("blocklists");
        symlink(&external, &dir).unwrap();

        assert!(is_containment(&open_trusted_blocklists_root(&dir, false)));
        assert!(external.join("malware_security_tif.db").is_dir());
        assert_eq!(std::fs::read(external.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn retirement_deletes_nothing_once_the_directory_left_the_tree() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let versioned = publish_version(&root, "malware_security_tif.db", MD5);
        let moved = temp.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();

        assert!(is_containment(&remove_stable_db_and_current_version_in(
            &root,
            OsStr::new("malware_security_tif.db")
        )));
        assert!(moved.join("malware_security_tif.db/.current").exists());
        assert!(moved
            .join(versioned.file_name().unwrap())
            .join("data.mdb")
            .exists());
    }

    #[test]
    fn publication_creates_nothing_once_the_directory_left_the_tree() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let moved = temp.path().join("moved");
        std::fs::rename(&dir, &moved).unwrap();

        let result = publish_current_db_path_in(
            &root,
            OsStr::new("ads_tracking_multi.db"),
            OsStr::new(&format!("ads_tracking_multi.{MD5}.db")),
        );

        assert!(is_containment(&result), "{:?}", result.err());
        assert_eq!(std::fs::read_dir(&moved).unwrap().count(), 0);
    }

    #[test]
    fn publication_leaves_the_target_of_a_planted_temp_pointer_untouched() {
        let temp = TempDir::new().unwrap();
        let (dir, root) = blocklists_root(&temp);
        let base = dir.join("ads_tracking_multi.db");
        std::fs::create_dir(&base).unwrap();
        let victim = temp.path().join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        symlink(&victim, base.join(".current.tmp")).unwrap();
        let before = file_id(&victim);

        let versioned = publish_version(&root, "ads_tracking_multi.db", MD5);

        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        assert_eq!(file_id(&victim), before);
        assert_eq!(
            resolve_existing_current_db_path_strict(&root, OsStr::new("ads_tracking_multi.db"))
                .unwrap(),
            Some(versioned)
        );
    }
}
