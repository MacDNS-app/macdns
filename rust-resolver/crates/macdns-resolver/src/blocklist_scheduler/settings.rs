// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Translation of the blocklist selection (macdns format) into the
//! in-memory `BlocklistConfig` consumed by the scheduler.

use super::categories::MacdnsBlocklistSettings;
use crate::lmdb::containment::{open_trusted_blocklists_root, stat_at_nofollow, VerifiedDirChain};
use crate::lmdb::paths::{
    resolve_current_db_path_strict, resolve_existing_current_db_path_strict, with_context,
};
use crate::lmdb::{BlockAction, BlocklistConfig, BlocklistEntry, BlocklistError, Result};
use macdns_config::blocklist_catalog::{Category, Level};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(super) enum FullTifGeneration {
    NotSelected,
    FakeOnly,
    Legacy,
    Split { retired_stable_present: bool },
}

impl FullTifGeneration {
    pub(super) fn migration_pending(self) -> bool {
        matches!(
            self,
            Self::Split {
                retired_stable_present: true
            }
        )
    }
}

pub(super) struct TranslatedConfig {
    pub(super) config: BlocklistConfig,
    /// Stable paths the downloader publishes the selected lists under.
    pub(super) selected_base_paths: Vec<PathBuf>,
    pub(super) full_tif_generation: FullTifGeneration,
    pub(super) retired_full_tif_path: Option<PathBuf>,
}

/// Translates macdns settings into the generic runtime config.
///
/// The stable pointer directory scheme is `{identifier}_{file}.db` inside
/// `blocklists_dir`, one per list file the selected level blocks with
/// (`macdns_config::blocklist_catalog`). When that directory contains
/// `.current`, the live LMDB path is resolved from the pointer so reloads can
/// open a content-versioned env without colliding with the previous mmap.
///
/// The tag is the identifier only, with no level suffix: lookup history
/// records it, and the App matches it exactly against the catalog's
/// identifiers.
pub(super) fn translate_with_generation(
    settings: &MacdnsBlocklistSettings,
    blocklists_dir: &Path,
) -> Result<TranslatedConfig> {
    let mut blocklists = Vec::new();
    if !settings.enabled {
        return Ok(TranslatedConfig {
            config: BlocklistConfig {
                enabled: false,
                blocklists,
            },
            selected_base_paths: Vec::new(),
            full_tif_generation: FullTifGeneration::NotSelected,
            retired_full_tif_path: None,
        });
    }

    let verified_dir = open_blocklists_dir(blocklists_dir)?;
    let verified_dir = verified_dir.as_ref();
    let mut selected_base_paths = Vec::new();
    let mut full_tif_generation = FullTifGeneration::NotSelected;
    let mut retired_full_tif_path = None;

    for cat in &settings.categories {
        if !cat.enabled {
            continue;
        }
        // Parse through the BlockAction deserializer so this accepts exactly
        // the strings the runtime config accepts.
        let action: BlockAction =
            serde_json::from_value(serde_json::Value::String(cat.action.clone())).map_err(|e| {
                BlocklistError::Config(format!(
                    "invalid action '{}' in category '{}': {}",
                    cat.action, cat.identifier, e
                ))
            })?;

        if is_full_tif(&cat.identifier, &cat.level) {
            // The downloader only fetches the split generation.
            selected_base_paths.extend(
                db_stems_for_selection(&cat.identifier, &cat.level)
                    .iter()
                    .map(|stem| base_db_path(blocklists_dir, &cat.identifier, stem)),
            );
            let fake_path = resolve_db_path(verified_dir, blocklists_dir, &cat.identifier, "fake")?;
            blocklists.push(BlocklistEntry {
                tag: cat.identifier.clone(),
                db_path: fake_path,
                action,
            });

            let (paths, generation) = resolve_full_tif_generation(verified_dir)?;
            full_tif_generation = generation;
            if generation.migration_pending() {
                retired_full_tif_path = Some(blocklists_dir.join("malware_security_tif.db"));
            }
            for db_path in paths {
                blocklists.push(BlocklistEntry {
                    tag: cat.identifier.clone(),
                    db_path,
                    action,
                });
            }
            continue;
        }

        for stem in db_stems_for_selection(&cat.identifier, &cat.level) {
            selected_base_paths.push(base_db_path(blocklists_dir, &cat.identifier, &stem));
            let db_path = resolve_db_path(verified_dir, blocklists_dir, &cat.identifier, &stem)?;
            blocklists.push(BlocklistEntry {
                tag: cat.identifier.clone(),
                db_path,
                action,
            });
        }
    }

    Ok(TranslatedConfig {
        config: BlocklistConfig {
            enabled: settings.enabled,
            blocklists,
        },
        selected_base_paths,
        full_tif_generation,
        retired_full_tif_path,
    })
}

fn base_db_path(blocklists_dir: &Path, identifier: &str, stem: &str) -> PathBuf {
    blocklists_dir.join(format!("{identifier}_{stem}.db"))
}

/// Opens `blocklists_dir` as the trusted `blocklists/` root. `None` when it
/// does not exist yet, which makes every base absent. A symlink or
/// non-directory is `Containment`.
fn open_blocklists_dir(blocklists_dir: &Path) -> Result<Option<VerifiedDirChain>> {
    match open_trusted_blocklists_root(blocklists_dir, false) {
        Ok(root) => Ok(Some(root)),
        Err(BlocklistError::Io(io)) if io.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn resolve_db_path(
    verified_dir: Option<&VerifiedDirChain>,
    blocklists_dir: &Path,
    identifier: &str,
    stem: &str,
) -> Result<PathBuf> {
    let base_path = base_db_path(blocklists_dir, identifier, stem);
    let Some(dir) = verified_dir else {
        return Ok(base_path);
    };
    let base_name = base_path.file_name().unwrap_or_default();
    resolve_current_db_path_strict(dir, base_name).map_err(|error| {
        with_context(
            error,
            format!(
                "enabled category '{}' level '{}' has invalid db '{}'",
                identifier,
                stem,
                base_path.display()
            ),
        )
    })
}

/// Live Full TIF selection. Both split parts win when both resolve. A part
/// that is only pending (`Ok(None)`) falls back to the legacy env, or to the
/// fake list alone when there is none. A part whose pointer is a plain name
/// outside the grammar (`InvalidPointerName`) falls back only to a legacy env
/// that validates. Every other error, `Containment` included, fails the
/// selection so the previous live snapshot stays.
fn resolve_full_tif_generation(
    verified_dir: Option<&VerifiedDirChain>,
) -> Result<(Vec<PathBuf>, FullTifGeneration)> {
    let Some(dir) = verified_dir else {
        return Ok((Vec::new(), FullTifGeneration::FakeOnly));
    };
    let legacy_name = OsStr::new("malware_security_tif.db");
    let retired_stable_present = stat_at_nofollow(dir.dir_fd(), legacy_name)?.is_some();

    let part1 = resolve_split_part(dir, OsStr::new("malware_security_tif-1.db"))?;
    let part2 = resolve_split_part(dir, OsStr::new("malware_security_tif-2.db"))?;
    let invalid_name = match (part1, part2) {
        (SplitPart::Ready(part1), SplitPart::Ready(part2)) => {
            return Ok((
                vec![part1, part2],
                FullTifGeneration::Split {
                    retired_stable_present,
                },
            ))
        }
        (SplitPart::InvalidName(error), _) | (_, SplitPart::InvalidName(error)) => Some(error),
        _ => None,
    };

    let legacy = resolve_existing_current_db_path_strict(dir, legacy_name)
        .map_err(|error| with_context(error, "legacy Full TIF database is invalid".into()))?;
    match (legacy, invalid_name) {
        (Some(legacy), _) => Ok((vec![legacy], FullTifGeneration::Legacy)),
        (None, Some(error)) => Err(error),
        (None, None) => Ok((Vec::new(), FullTifGeneration::FakeOnly)),
    }
}

enum SplitPart {
    Ready(PathBuf),
    Pending,
    InvalidName(BlocklistError),
}

fn resolve_split_part(dir: &VerifiedDirChain, base_name: &OsStr) -> Result<SplitPart> {
    let base_path = dir.path().join(base_name);
    match resolve_existing_current_db_path_strict(dir, base_name) {
        Ok(Some(path)) => Ok(SplitPart::Ready(path)),
        Ok(None) => {
            log::warn!(
                "Full TIF split part is unavailable: {}",
                base_path.display()
            );
            Ok(SplitPart::Pending)
        }
        Err(error @ BlocklistError::InvalidPointerName(_)) => {
            log::warn!(
                "Full TIF split part is invalid and will not be selected: {}: {}",
                base_path.display(),
                error
            );
            Ok(SplitPart::InvalidName(with_context(
                error,
                format!("Full TIF split part {} is invalid", base_path.display()),
            )))
        }
        Err(error) => Err(with_context(
            error,
            format!("Full TIF split part {} is invalid", base_path.display()),
        )),
    }
}

/// The list files a persisted selection blocks with, from the catalog. A
/// selection the catalog does not hold reads the database its level names.
fn db_stems_for_selection(identifier: &str, level: &str) -> Vec<String> {
    selected_files(identifier, level).map_or_else(
        || vec![level.to_owned()],
        |files| files.iter().map(|file| (*file).to_owned()).collect(),
    )
}

/// Malware & Security at its full TIF level, whose split databases replace the
/// legacy `malware_security_tif.db` (`resolve_full_tif_generation`).
fn is_full_tif(identifier: &str, level: &str) -> bool {
    Category::from_identifier(identifier) == Some(Category::MalwareSecurity)
        && Category::MalwareSecurity.level_for_list_id(level) == Level::Ultimate
}

fn selected_files(identifier: &str, level: &str) -> Option<&'static [&'static str]> {
    let category = Category::from_identifier(identifier)?;
    Some(category.entry(category.level_for_list_id(level))?.files)
}

#[cfg(test)]
mod tests {
    use super::super::categories::MacdnsCategoryConfig;
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn translate(
        settings: &MacdnsBlocklistSettings,
        blocklists_dir: &Path,
    ) -> Result<BlocklistConfig> {
        translate_with_generation(settings, blocklists_dir).map(|translated| translated.config)
    }

    fn sample_settings() -> MacdnsBlocklistSettings {
        MacdnsBlocklistSettings {
            enabled: true,
            categories: vec![
                MacdnsCategoryConfig {
                    identifier: "ads_tracking".into(),
                    level: "multi".into(),
                    action: "nxdomain".into(),
                    enabled: true,
                },
                MacdnsCategoryConfig {
                    identifier: "adult".into(),
                    level: "nsfw".into(),
                    action: "nxdomain".into(),
                    enabled: false,
                },
                MacdnsCategoryConfig {
                    identifier: "malware_security".into(),
                    level: "tif.medium".into(),
                    action: "192.168.1.1".into(),
                    enabled: true,
                },
            ],
        }
    }

    fn full_tif_settings() -> MacdnsBlocklistSettings {
        MacdnsBlocklistSettings {
            enabled: true,
            categories: vec![MacdnsCategoryConfig {
                identifier: "malware_security".into(),
                level: "tif".into(),
                action: "nxdomain".into(),
                enabled: true,
            }],
        }
    }

    fn publish_valid_versioned_db(base_path: &Path, digest: &str) -> PathBuf {
        crate::lmdb::containment::test_support::publish_env(base_path, digest)
    }

    fn full_tif_paths(translated: &TranslatedConfig) -> Vec<PathBuf> {
        translated
            .config
            .blocklists
            .iter()
            .filter(|entry| entry.tag == "malware_security")
            .map(|entry| entry.db_path.clone())
            .collect()
    }

    #[test]
    fn full_tif_uses_legacy_until_both_split_parts_are_valid() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        let legacy = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif.db"),
            "0123456789abcdef0123456789abcdef",
        );
        publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-1.db"),
            "123456789abcdef0123456789abcdef0",
        );

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(
            full_tif_paths(&translated),
            vec![temp.path().join("malware_security_fake.db"), legacy]
        );
        assert_eq!(translated.full_tif_generation, FullTifGeneration::Legacy);
    }

    #[test]
    fn full_tif_clean_install_with_one_part_uses_fake_only() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-1.db"),
            "0123456789abcdef0123456789abcdef",
        );

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(
            full_tif_paths(&translated),
            vec![temp.path().join("malware_security_fake.db")]
        );
        assert_eq!(translated.full_tif_generation, FullTifGeneration::FakeOnly);
    }

    #[test]
    fn full_tif_complete_split_excludes_legacy_path() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        let legacy = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let part1 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-1.db"),
            "123456789abcdef0123456789abcdef0",
        );
        let part2 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-2.db"),
            "23456789abcdef0123456789abcdef01",
        );

        let translated = translate_with_generation(&settings, temp.path()).unwrap();
        let paths = full_tif_paths(&translated);

        assert_eq!(
            paths,
            vec![temp.path().join("malware_security_fake.db"), part1, part2]
        );
        assert!(!paths.contains(&legacy));
        assert_eq!(
            translated.full_tif_generation,
            FullTifGeneration::Split {
                retired_stable_present: true
            }
        );
    }

    #[test]
    fn full_tif_complete_split_without_old_has_no_pending_migration() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        let part1 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-1.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let part2 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-2.db"),
            "123456789abcdef0123456789abcdef0",
        );

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(
            full_tif_paths(&translated),
            vec![temp.path().join("malware_security_fake.db"), part1, part2]
        );
        assert_eq!(
            translated.full_tif_generation,
            FullTifGeneration::Split {
                retired_stable_present: false
            }
        );
        assert!(!translated.full_tif_generation.migration_pending());
    }

    #[test]
    fn full_tif_invalid_split_pointer_preserves_valid_legacy() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        let legacy = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let part1 = temp.path().join("malware_security_tif-1.db");
        std::fs::create_dir_all(&part1).unwrap();
        std::fs::write(part1.join(".current"), "missing-version.db").unwrap();

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(
            full_tif_paths(&translated),
            vec![temp.path().join("malware_security_fake.db"), legacy]
        );
        assert_eq!(translated.full_tif_generation, FullTifGeneration::Legacy);
    }

    #[test]
    fn full_tif_never_returns_legacy_and_split_paths_together() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        let legacy = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let part1 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-1.db"),
            "123456789abcdef0123456789abcdef0",
        );
        let part2 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-2.db"),
            "23456789abcdef0123456789abcdef01",
        );

        let paths = full_tif_paths(&translate_with_generation(&settings, temp.path()).unwrap());

        assert_eq!(
            paths,
            vec![temp.path().join("malware_security_fake.db"), part1, part2]
        );
        assert!(!paths.contains(&legacy));
    }

    #[test]
    fn full_tif_pointerless_legacy_dir_with_incomplete_split_uses_fake_only() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        std::fs::create_dir_all(temp.path().join("malware_security_tif.db")).unwrap();
        publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-1.db"),
            "0123456789abcdef0123456789abcdef",
        );

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(
            full_tif_paths(&translated),
            vec![temp.path().join("malware_security_fake.db")]
        );
        assert_eq!(translated.full_tif_generation, FullTifGeneration::FakeOnly);
    }

    #[test]
    fn full_tif_complete_split_allows_invalid_present_legacy() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        std::fs::create_dir_all(temp.path().join("malware_security_tif.db")).unwrap();
        let part1 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-1.db"),
            "0123456789abcdef0123456789abcdef",
        );
        let part2 = publish_valid_versioned_db(
            &temp.path().join("malware_security_tif-2.db"),
            "123456789abcdef0123456789abcdef0",
        );

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(
            full_tif_paths(&translated),
            vec![temp.path().join("malware_security_fake.db"), part1, part2]
        );
        assert_eq!(
            translated.full_tif_generation,
            FullTifGeneration::Split {
                retired_stable_present: true
            }
        );
        assert!(translated.full_tif_generation.migration_pending());
    }

    /// The downloader names its reports by these paths, so they decide which
    /// download failures belong to the selection.
    #[test]
    fn selected_base_paths_are_the_stable_paths_of_enabled_categories() {
        let translated = translate_with_generation(&sample_settings(), Path::new("/base")).unwrap();

        assert_eq!(
            translated.selected_base_paths,
            vec![
                PathBuf::from("/base/ads_tracking_multi.db"),
                PathBuf::from("/base/malware_security_fake.db"),
                PathBuf::from("/base/malware_security_tif.medium.db"),
            ]
        );
    }

    #[test]
    fn selected_base_paths_stay_stable_when_a_version_is_published() {
        let temp = TempDir::new().unwrap();
        let settings = sample_settings();
        let base = temp.path().join("ads_tracking_multi.db");
        let versioned = publish_valid_versioned_db(&base, "0123456789abcdef0123456789abcdef");

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(translated.config.blocklists[0].db_path, versioned);
        assert_eq!(translated.selected_base_paths[0], base);
    }

    #[test]
    fn full_tif_selects_the_split_parts_the_downloader_fetches() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        publish_valid_versioned_db(
            &temp.path().join("malware_security_tif.db"),
            "0123456789abcdef0123456789abcdef",
        );

        let translated = translate_with_generation(&settings, temp.path()).unwrap();

        assert_eq!(translated.full_tif_generation, FullTifGeneration::Legacy);
        assert_eq!(
            translated.selected_base_paths,
            vec![
                temp.path().join("malware_security_fake.db"),
                temp.path().join("malware_security_tif-1.db"),
                temp.path().join("malware_security_tif-2.db"),
            ]
        );
    }

    #[test]
    fn translate_expands_enabled_entries() {
        let out = translate(&sample_settings(), Path::new("/base")).unwrap();
        assert!(out.enabled);
        assert_eq!(out.blocklists.len(), 3);
    }

    #[test]
    fn translate_skips_disabled_category() {
        let out = translate(&sample_settings(), Path::new("/base")).unwrap();
        assert!(out.blocklists.iter().all(|e| e.tag != "adult"));
    }

    #[test]
    fn translate_disabled_settings_do_not_touch_db_paths() {
        let mut settings = sample_settings();
        settings.enabled = false;

        let out = translate(&settings, Path::new("/base")).unwrap();

        assert!(!out.enabled);
        assert!(out.blocklists.is_empty());
    }

    /// The databases each persisted selection reads. Full TIF (`tif`) has its
    /// own path through `resolve_full_tif_generation`.
    #[test]
    fn each_selection_reads_the_databases_of_its_list_files() {
        let cases: [(&str, &str, &[&str]); 18] = [
            ("ads_tracking", "light", &["light"]),
            ("ads_tracking", "multi", &["multi"]),
            ("ads_tracking", "pro", &["pro"]),
            ("ads_tracking", "pro.plus", &["pro.plus"]),
            ("ads_tracking", "ultimate", &["ultimate"]),
            ("malware_security", "fake", &["fake"]),
            ("malware_security", "tif.mini", &["fake", "tif.mini"]),
            ("malware_security", "tif.medium", &["fake", "tif.medium"]),
            ("adult", "nsfw", &["nsfw"]),
            ("gambling", "gambling.mini", &["gambling.mini"]),
            ("gambling", "gambling.medium", &["gambling.medium"]),
            ("gambling", "gambling", &["gambling"]),
            ("social", "social", &["social"]),
            ("misc", "popupads", &["popupads"]),
            ("misc", "urlshortener", &["popupads", "urlshortener"]),
            ("misc", "doh", &["popupads", "urlshortener", "doh"]),
            // A selection the catalog does not hold reads the database its
            // level names, as it always has.
            ("ads_trackers", "normal", &["normal"]),
            ("misc", "Doh", &["Doh"]),
        ];
        for (identifier, level, stems) in cases {
            assert_eq!(
                db_stems_for_selection(identifier, level),
                stems,
                "{identifier} {level}"
            );
        }
    }

    #[test]
    fn translate_uses_identifier_levelstem_db_filename() {
        let out = translate(&sample_settings(), Path::new("/base")).unwrap();
        let ads = &out.blocklists[0];
        assert_eq!(ads.db_path, PathBuf::from("/base/ads_tracking_multi.db"));
        assert_eq!(ads.tag, "ads_tracking");
        assert_eq!(ads.action, BlockAction::Nxdomain);
    }

    #[test]
    fn translate_accepts_null_action_written_by_the_agent() {
        let mut settings = sample_settings();
        settings.categories[0].action = "null".into();

        let out = translate(&settings, Path::new("/base")).unwrap();

        assert_eq!(out.blocklists[0].action, BlockAction::Null);
    }

    #[test]
    fn translate_treats_pointerless_non_lmdb_base_dir_as_absent() {
        let temp = TempDir::new().unwrap();
        let settings = sample_settings();

        let base = temp.path().join("ads_tracking_multi.db");
        std::fs::create_dir_all(&base).unwrap();

        let translated = translate(&settings, temp.path()).unwrap();
        let ads = translated
            .blocklists
            .iter()
            .find(|entry| entry.tag == "ads_tracking")
            .unwrap();
        assert_eq!(ads.db_path, base);
    }

    #[test]
    fn translate_malware_with_custom_ip_action() {
        let out = translate(&sample_settings(), Path::new("/base")).unwrap();
        let malware_paths: Vec<_> = out
            .blocklists
            .iter()
            .filter(|e| e.tag == "malware_security")
            .map(|e| e.db_path.clone())
            .collect();
        assert_eq!(
            malware_paths,
            vec![
                PathBuf::from("/base/malware_security_fake.db"),
                PathBuf::from("/base/malware_security_tif.medium.db"),
            ]
        );
        for malware in out
            .blocklists
            .iter()
            .filter(|e| e.tag == "malware_security")
        {
            match malware.action {
                BlockAction::CustomIp(ip) => assert_eq!(ip.to_string(), "192.168.1.1"),
                other => panic!("expected CustomIp, got {:?}", other),
            }
        }
    }

    #[test]
    fn translate_uses_current_pointer_when_published() {
        let temp = TempDir::new().unwrap();
        let settings = sample_settings();

        let base = temp.path().join("ads_tracking_multi.db");
        let md5 = "0123456789abcdef0123456789abcdef";
        let versioned = temp.path().join(format!("ads_tracking_multi.{md5}.db"));
        std::fs::create_dir_all(&base).unwrap();
        drop(crate::lmdb::containment::test_support::create_env(&versioned).unwrap());
        std::fs::write(
            base.join(".current"),
            format!("ads_tracking_multi.{md5}.db"),
        )
        .unwrap();

        let out = translate(&settings, temp.path()).unwrap();
        assert_eq!(out.blocklists[0].db_path, versioned);
    }

    #[test]
    fn translate_errors_when_enabled_current_pointer_is_broken() {
        let temp = TempDir::new().unwrap();
        let settings = sample_settings();

        let broken = temp.path().join("ads_tracking_multi.db");
        std::fs::create_dir_all(&broken).unwrap();
        std::fs::write(broken.join(".current"), "missing-version.db").unwrap();

        let err = translate(&settings, temp.path()).unwrap_err();
        assert!(format!("{err:?}").contains("invalid db"));
    }

    #[test]
    fn translate_unknown_action_errors() {
        let mut s = sample_settings();
        s.categories[0].action = "not_a_real_action".into();
        let err = translate(&s, Path::new("/base")).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains("invalid action"));
    }

    // Strict live selection

    use crate::lmdb::containment::test_support::{is_containment, mkfifo, within_two_seconds};
    use std::os::unix::fs::symlink;

    const MD5_A: &str = "0123456789abcdef0123456789abcdef";
    const MD5_B: &str = "123456789abcdef0123456789abcdef0";

    fn ads_settings() -> MacdnsBlocklistSettings {
        let mut settings = sample_settings();
        settings.categories.truncate(1);
        settings
    }

    #[test]
    fn a_fresh_blocklists_dir_is_pending_everywhere() {
        let temp = TempDir::new().unwrap();
        let dir = temp.path().join("blocklists");
        std::fs::create_dir(&dir).unwrap();

        let ads = translate_with_generation(&ads_settings(), &dir).unwrap();
        let tif = translate_with_generation(&full_tif_settings(), &dir).unwrap();

        assert_eq!(
            ads.config.blocklists[0].db_path,
            dir.join("ads_tracking_multi.db")
        );
        assert_eq!(tif.full_tif_generation, FullTifGeneration::FakeOnly);
        assert_eq!(
            full_tif_paths(&tif),
            vec![dir.join("malware_security_fake.db")]
        );
    }

    #[test]
    fn a_symlink_at_the_root_or_a_version_is_containment() {
        let temp = TempDir::new().unwrap();
        let external = temp.path().join("external");
        drop(
            crate::lmdb::containment::test_support::create_env(
                external.join("ads_tracking_multi.db"),
            )
            .unwrap(),
        );
        let link_root = temp.path().join("linked-blocklists");
        symlink(&external, &link_root).unwrap();
        assert!(is_containment(&translate(&ads_settings(), &link_root)));

        let dir = temp.path().join("blocklists");
        std::fs::create_dir(&dir).unwrap();

        let base = dir.join("ads_tracking_multi.db");
        std::fs::create_dir(&base).unwrap();
        let version = format!("ads_tracking_multi.{MD5_A}.db");
        std::fs::write(base.join(".current"), &version).unwrap();
        symlink(external.join("ads_tracking_multi.db"), dir.join(&version)).unwrap();
        assert!(is_containment(&translate(&ads_settings(), &dir)));

        assert!(!external.join("ads_tracking_multi.db/.current").exists());
    }

    #[test]
    fn a_fifo_at_current_data_or_lock_is_refused_without_blocking() {
        for fifo in [".current", "data.mdb", "lock.mdb"] {
            let temp = TempDir::new().unwrap();
            let dir = temp.path().to_path_buf();
            let versioned = publish_valid_versioned_db(&dir.join("ads_tracking_multi.db"), MD5_A);
            let target = match fifo {
                ".current" => dir.join("ads_tracking_multi.db/.current"),
                name => versioned.join(name),
            };
            std::fs::remove_file(&target).unwrap();
            mkfifo(&target);

            let result = within_two_seconds(move || translate(&ads_settings(), &dir));
            assert!(is_containment(&result), "{fifo}: {result:?}");
        }
    }

    /// A broken in-tree `.current` symlink on a split part keeps the live
    /// snapshot (the selection fails) instead of dropping to the fake list.
    #[test]
    fn full_tif_symlinked_split_pointer_is_containment_not_fake_only() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        publish_valid_versioned_db(&temp.path().join("malware_security_tif-2.db"), MD5_B);
        let part1 = temp.path().join("malware_security_tif-1.db");
        std::fs::create_dir(&part1).unwrap();
        symlink(temp.path().join("missing-pointer"), part1.join(".current")).unwrap();

        assert!(is_containment(&translate_with_generation(
            &settings,
            temp.path()
        )));
    }

    #[test]
    fn full_tif_pointer_to_another_base_fails_the_selection_even_with_legacy() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        publish_valid_versioned_db(&temp.path().join("malware_security_tif.db"), MD5_A);
        publish_valid_versioned_db(&temp.path().join("malware_security_tif-2.db"), MD5_B);
        let part1 = temp.path().join("malware_security_tif-1.db");
        std::fs::create_dir(&part1).unwrap();
        std::fs::write(part1.join(".current"), format!("other.{MD5_A}.db")).unwrap();

        assert!(is_containment(&translate_with_generation(
            &settings,
            temp.path()
        )));
    }

    #[test]
    fn full_tif_invalid_pointer_name_without_legacy_fails() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        let part1 = temp.path().join("malware_security_tif-1.db");
        std::fs::create_dir(&part1).unwrap();
        std::fs::write(part1.join(".current"), "missing-version.db").unwrap();

        assert!(matches!(
            translate_with_generation(&settings, temp.path()),
            Err(BlocklistError::InvalidPointerName(_))
        ));
    }

    #[test]
    fn full_tif_split_pointer_to_a_missing_version_fails_hard_even_with_legacy() {
        let temp = TempDir::new().unwrap();
        let settings = full_tif_settings();
        publish_valid_versioned_db(&temp.path().join("malware_security_tif.db"), MD5_A);
        publish_valid_versioned_db(&temp.path().join("malware_security_tif-2.db"), MD5_B);
        let part1 = temp.path().join("malware_security_tif-1.db");
        std::fs::create_dir(&part1).unwrap();
        std::fs::write(
            part1.join(".current"),
            format!("malware_security_tif-1.{MD5_A}.db"),
        )
        .unwrap();

        assert!(translate_with_generation(&settings, temp.path()).is_err());
    }
}
