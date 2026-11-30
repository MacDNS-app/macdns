// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The scheduler's blocklist selection, read from the `blocklist` fragment of
//! `state.json`, its only persisted home.
//!
//! The caller holds `state.json.lock` around the read and everything it
//! publishes from it. This module takes no lock and never writes.

use super::categories::{MacdnsBlocklistSettings, MacdnsCategoryConfig, SCHEMA_VERSION};
use super::settings::{translate_with_generation, TranslatedConfig};
use crate::lmdb::Result;
use macdns_config::blocklist::{self, BlocklistFragment, FragmentRead};
use std::path::Path;

/// The selection `state.json` holds, translated for `blocklists_dir`.
///
/// A `state.json` this build cannot use (missing fragment, newer schema,
/// above 16 MiB, unreadable, malformed or above the fragment limits) gives
/// the default profile in memory with one warning: DNS keeps filtering with
/// the fresh-install selection, and the file is left for the build that
/// wrote it or for the user to repair.
pub(super) fn load_from_state(
    state_path: &Path,
    blocklists_dir: &Path,
) -> Result<TranslatedConfig> {
    let fragment = match blocklist::read(state_path) {
        FragmentRead::Valid(fragment) => fragment,
        unusable => {
            log::warn!(
                "blocklist: {} has no usable blocklist settings ({}); filtering with the default profile",
                state_path.display(),
                describe(&unusable)
            );
            return default_profile(blocklists_dir);
        }
    };
    translate_with_generation(&settings_for(&fragment), blocklists_dir)
}

/// The fresh-install selection, translated for `blocklists_dir`, for a
/// `state.json` this build cannot use or cannot lock.
pub(super) fn default_profile(blocklists_dir: &Path) -> Result<TranslatedConfig> {
    translate_with_generation(
        &settings_for(&BlocklistFragment::default_profile()),
        blocklists_dir,
    )
}

fn describe(read: &FragmentRead) -> String {
    match read {
        FragmentRead::Valid(_) => "valid".to_owned(),
        FragmentRead::Missing => "no blocklist fragment".to_owned(),
        FragmentRead::Malformed => "malformed blocklist fragment".to_owned(),
        FragmentRead::TooLarge(reason) => reason.clone(),
        FragmentRead::IncompatibleSchema(version) => {
            format!("written by a newer build, schemaVersion {version}")
        }
        FragmentRead::InvalidState(reason) => format!("unreadable state: {reason}"),
        FragmentRead::FileTooLarge(bytes) => format!("file of {bytes} bytes is above 16 MiB"),
        FragmentRead::Io(reason) => format!("I/O failure: {reason}"),
    }
}

/// The fragment in the scheduler's vocabulary. An empty `db_base_path` makes
/// `translate_with_generation` use `blocklists_dir` itself.
fn settings_for(fragment: &BlocklistFragment) -> MacdnsBlocklistSettings {
    MacdnsBlocklistSettings {
        version: SCHEMA_VERSION,
        enabled: fragment.enabled,
        categories: fragment
            .categories
            .iter()
            .map(|category| MacdnsCategoryConfig {
                name: category.name.clone(),
                identifier: category.identifier.clone(),
                level: category.level.clone(),
                action: category.action.clone(),
                enabled: category.enabled,
            })
            .collect(),
        db_base_path: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use tempfile::TempDir;

    fn tags(translated: &TranslatedConfig) -> Vec<(String, PathBuf)> {
        translated
            .config
            .blocklists
            .iter()
            .map(|entry| (entry.tag.clone(), entry.db_path.clone()))
            .collect()
    }

    fn default_tags(blocklists_dir: &Path) -> Vec<(String, PathBuf)> {
        tags(&default_profile(blocklists_dir).unwrap())
    }

    fn snapshot(path: &Path) -> Option<(Vec<u8>, std::time::SystemTime, u32)> {
        let metadata = std::fs::symlink_metadata(path).ok()?;
        let bytes = if metadata.is_file() && metadata.permissions().mode() & 0o400 != 0 {
            std::fs::read(path).unwrap()
        } else {
            Vec::new()
        };
        Some((
            bytes,
            metadata.modified().unwrap(),
            metadata.permissions().mode(),
        ))
    }

    fn category(identifier: &str, level: &str, enabled: bool) -> serde_json::Value {
        serde_json::json!({
            "name": identifier,
            "identifier": identifier,
            "level": level,
            "action": "null",
            "enabled": enabled
        })
    }

    #[test]
    fn a_valid_fragment_is_translated_under_the_blocklists_dir() {
        let temp = TempDir::new().unwrap();
        let blocklists = temp.path().join("blocklists");
        std::fs::create_dir_all(&blocklists).unwrap();
        let state = temp.path().join("state.json");
        std::fs::write(
            &state,
            serde_json::json!({
                "configRevision": 3,
                "blocklist": {
                    "enabled": true,
                    "categories": [
                        category("ads_tracking", "multi", true),
                        category("gambling", "gambling", false)
                    ],
                    "last_updated": 800_000_000.5
                }
            })
            .to_string(),
        )
        .unwrap();

        let translated = load_from_state(&state, &blocklists).unwrap();

        assert!(translated.config.enabled);
        assert_eq!(
            tags(&translated),
            vec![(
                "ads_tracking".to_owned(),
                blocklists.join("ads_tracking_multi.db")
            )]
        );
        assert_eq!(
            translated.selected_base_paths,
            vec![blocklists.join("ads_tracking_multi.db")]
        );
    }

    #[test]
    fn a_disabled_fragment_selects_nothing() {
        let temp = TempDir::new().unwrap();
        let state = temp.path().join("state.json");
        std::fs::write(
            &state,
            serde_json::json!({
                "blocklist": {
                    "enabled": false,
                    "categories": [category("ads_tracking", "multi", true)]
                }
            })
            .to_string(),
        )
        .unwrap();

        let translated = load_from_state(&state, temp.path()).unwrap();

        assert!(!translated.config.enabled);
        assert!(translated.config.blocklists.is_empty());
    }

    /// CTO decision Q4: every `state.json` this build cannot use filters with
    /// the default profile in memory, configure succeeds, and the file keeps
    /// its bytes, mtime and mode.
    #[test]
    fn an_unusable_state_filters_with_the_default_profile_and_writes_nothing() {
        let too_many: Vec<_> = (0..129)
            .map(|i| category(&format!("c{i}"), "multi", true))
            .collect();
        type Prepare = Box<dyn Fn(&Path)>;
        let mut cases: Vec<(&str, Prepare)> = vec![
            ("missing state.json", Box::new(|_: &Path| {})),
            (
                "no blocklist fragment",
                Box::new(|p: &Path| std::fs::write(p, r#"{"configRevision":2}"#).unwrap()),
            ),
            (
                "malformed fragment",
                Box::new(|p: &Path| {
                    std::fs::write(p, r#"{"blocklist":{"enabled":"yes","categories":[]}}"#).unwrap()
                }),
            ),
            (
                "fragment above 128 categories",
                Box::new(move |p: &Path| {
                    std::fs::write(
                        p,
                        serde_json::json!({
                            "blocklist": {"enabled": true, "categories": too_many.clone()}
                        })
                        .to_string(),
                    )
                    .unwrap()
                }),
            ),
            (
                "newer schema",
                Box::new(|p: &Path| {
                    std::fs::write(
                        p,
                        serde_json::json!({
                            "schemaVersion": 2,
                            "blocklist": {
                                "enabled": true,
                                "categories": [category("ads_tracking", "multi", true)]
                            }
                        })
                        .to_string(),
                    )
                    .unwrap()
                }),
            ),
            (
                "unparseable state",
                Box::new(|p: &Path| std::fs::write(p, b"{not json").unwrap()),
            ),
            (
                "state above 16 MiB",
                Box::new(|p: &Path| {
                    let file = std::fs::File::create(p).unwrap();
                    file.set_len(16 * 1024 * 1024 + 1).unwrap();
                }),
            ),
            (
                "unreadable state",
                Box::new(|p: &Path| {
                    std::fs::write(p, r#"{"blocklist":{"enabled":true,"categories":[]}}"#).unwrap();
                    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o000)).unwrap();
                }),
            ),
        ];
        // Running as root reads a mode 000 file, which is no I/O failure.
        if nix_is_root() {
            cases.pop();
        }

        for (name, prepare) in cases {
            let temp = TempDir::new().unwrap();
            let blocklists = temp.path().join("blocklists");
            std::fs::create_dir_all(&blocklists).unwrap();
            let state = temp.path().join("state.json");
            prepare(&state);
            let before = snapshot(&state);

            let translated = load_from_state(&state, &blocklists)
                .unwrap_or_else(|e| panic!("{name}: configure must not fail: {e}"));

            assert!(translated.config.enabled, "{name}");
            assert_eq!(tags(&translated), default_tags(&blocklists), "{name}");
            assert_eq!(snapshot(&state), before, "{name}: state.json was touched");
            let _ = std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o600));
        }
    }

    fn nix_is_root() -> bool {
        // SAFETY: `geteuid` has no preconditions.
        unsafe { libc::geteuid() == 0 }
    }
}
