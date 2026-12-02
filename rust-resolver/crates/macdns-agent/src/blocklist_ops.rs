// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Blocklist settings orchestration, session-admitted transactions, rollback
//! with stale-config guard, and [`NetworkReadyGate`] deferral for refreshes.

use crate::network_ready::NetworkReadyGate;
use crate::traits::{
    AgentClock, BlocklistResolverBackend, ResolverLifecycleState, SessionBlocklistApplyResult,
    SessionBlocklistUpdateResult,
};
use macdns_config::abi::{self as config_abi, AbiPart};
use macdns_config::blocklist::{
    self as config_blocklist, BlocklistCategory as ConfigBlocklistCategory, BlocklistFragment,
    FragmentRead, LastUpdatedPolicy,
};
use macdns_config::file_lock;
use macdns_config::json_codec;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

/// Top-level blocklist categories in `BlocklistCategory.allCases` order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BlocklistCategory {
    AdsTracking,
    MalwareSecurity,
    AdultContent,
    Gambling,
    SocialMedia,
    Miscellaneous,
}

impl BlocklistCategory {
    pub const ALL: [Self; 6] = [
        Self::AdsTracking,
        Self::MalwareSecurity,
        Self::AdultContent,
        Self::Gambling,
        Self::SocialMedia,
        Self::Miscellaneous,
    ];

    pub const fn identifier(self) -> &'static str {
        match self {
            Self::AdsTracking => "ads_tracking",
            Self::MalwareSecurity => "malware_security",
            Self::AdultContent => "adult",
            Self::Gambling => "gambling",
            Self::SocialMedia => "social",
            Self::Miscellaneous => "misc",
        }
    }

    pub const fn raw_name(self) -> &'static str {
        match self {
            Self::AdsTracking => "Ads & Tracking",
            Self::MalwareSecurity => "Malware & Security",
            Self::AdultContent => "Adult Content",
            Self::Gambling => "Gambling",
            Self::SocialMedia => "Social Media",
            Self::Miscellaneous => "Miscellaneous",
        }
    }

    /// Matches by prefix because legacy identifiers may carry a level suffix.
    pub fn from_identifier(identifier: &str) -> Option<Self> {
        if identifier.starts_with("ads_tracking") {
            Some(Self::AdsTracking)
        } else if identifier.starts_with("malware_security") {
            Some(Self::MalwareSecurity)
        } else if identifier.starts_with("adult") {
            Some(Self::AdultContent)
        } else if identifier.starts_with("gambling") {
            Some(Self::Gambling)
        } else if identifier.starts_with("social") {
            Some(Self::SocialMedia)
        } else if identifier.starts_with("misc") {
            Some(Self::Miscellaneous)
        } else {
            None
        }
    }
}

/// Strength level for a [`BlocklistCategory`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CategoryLevel {
    Disabled,
    Light,
    Normal,
    Pro,
    ProPlus,
    Ultimate,
}

impl CategoryLevel {
    pub fn from_level_string(level_str: &str, category: BlocklistCategory) -> Self {
        match (category, level_str) {
            (BlocklistCategory::AdsTracking, "light") => Self::Light,
            (BlocklistCategory::AdsTracking, "multi") => Self::Normal,
            (BlocklistCategory::AdsTracking, "pro") => Self::Pro,
            (BlocklistCategory::AdsTracking, "pro.plus") => Self::ProPlus,
            (BlocklistCategory::AdsTracking, "ultimate") => Self::Ultimate,

            (BlocklistCategory::MalwareSecurity, "fake") => Self::Light,
            (BlocklistCategory::MalwareSecurity, "tif.mini") => Self::Normal,
            (BlocklistCategory::MalwareSecurity, "tif.medium") => Self::Pro,
            (BlocklistCategory::MalwareSecurity, "tif") => Self::Ultimate,

            (BlocklistCategory::AdultContent, "nsfw") => Self::Light,

            (BlocklistCategory::Gambling, "gambling.mini") => Self::Light,
            (BlocklistCategory::Gambling, "gambling.medium") => Self::Normal,
            (BlocklistCategory::Gambling, "gambling") => Self::Pro,

            (BlocklistCategory::SocialMedia, "social") => Self::Light,

            (BlocklistCategory::Miscellaneous, "popupads") => Self::Light,
            (BlocklistCategory::Miscellaneous, "urlshortener") => Self::Normal,
            (BlocklistCategory::Miscellaneous, "doh") => Self::Pro,

            _ => Self::Disabled,
        }
    }

    pub const fn to_level_string(
        self,
        category: BlocklistCategory,
    ) -> (&'static str, &'static str) {
        match (category, self) {
            (_, Self::Disabled) => ("", ""),

            (BlocklistCategory::AdsTracking, Self::Light) => ("light", "Light"),
            (BlocklistCategory::AdsTracking, Self::Normal) => ("multi", "Normal"),
            (BlocklistCategory::AdsTracking, Self::Pro) => ("pro", "Pro"),
            (BlocklistCategory::AdsTracking, Self::ProPlus) => ("pro.plus", "Pro Plus"),
            (BlocklistCategory::AdsTracking, Self::Ultimate) => ("ultimate", "Ultimate"),

            (BlocklistCategory::MalwareSecurity, Self::Light) => ("fake", "Light"),
            (BlocklistCategory::MalwareSecurity, Self::Normal) => ("tif.mini", "Normal"),
            (BlocklistCategory::MalwareSecurity, Self::Pro) => ("tif.medium", "Pro"),
            (BlocklistCategory::MalwareSecurity, Self::Ultimate) => ("tif", "Ultimate"),

            (BlocklistCategory::AdultContent, Self::Light) => ("nsfw", ""),

            (BlocklistCategory::Gambling, Self::Light) => ("gambling.mini", "Light"),
            (BlocklistCategory::Gambling, Self::Normal) => ("gambling.medium", "Normal"),
            (BlocklistCategory::Gambling, Self::Pro) => ("gambling", "Pro"),

            (BlocklistCategory::SocialMedia, Self::Light) => ("social", ""),

            (BlocklistCategory::Miscellaneous, Self::Light) => ("popupads", "Light"),
            (BlocklistCategory::Miscellaneous, Self::Normal) => ("urlshortener", "Normal"),
            (BlocklistCategory::Miscellaneous, Self::Pro) => ("doh", "Pro"),

            _ => ("", ""),
        }
    }
}

/// One category entry in [`BlocklistSettings`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryConfig {
    pub name: String,
    pub identifier: String,
    pub level: String,
    pub action: String,
    pub enabled: bool,
}

impl CategoryConfig {
    pub fn new(
        name: impl Into<String>,
        identifier: impl Into<String>,
        level: impl Into<String>,
    ) -> Self {
        Self {
            name: name.into(),
            identifier: identifier.into(),
            level: level.into(),
            action: "null".to_owned(),
            enabled: true,
        }
    }

    pub fn with_action(
        name: impl Into<String>,
        identifier: impl Into<String>,
        level: impl Into<String>,
        action: impl Into<String>,
        enabled: bool,
    ) -> Self {
        Self {
            name: name.into(),
            identifier: identifier.into(),
            level: level.into(),
            action: action.into(),
            enabled,
        }
    }
}

/// Blocklist settings matching Swift `BlocklistSettings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BlocklistSettings {
    pub enabled: bool,
    pub categories: Vec<CategoryConfig>,
    #[serde(rename = "db_base_path")]
    pub db_base_path: String,
    #[serde(rename = "last_updated", skip_serializing_if = "Option::is_none")]
    pub last_updated: Option<f64>,
}

impl BlocklistSettings {
    /// The default profile of a fresh install.
    pub fn default_profile(db_base_path: impl Into<String>) -> Self {
        Self::from_fragment(BlocklistFragment::default_profile(), db_base_path)
    }

    pub fn from_fragment(fragment: BlocklistFragment, db_base_path: impl Into<String>) -> Self {
        Self {
            enabled: fragment.enabled,
            categories: fragment
                .categories
                .into_iter()
                .map(|c| CategoryConfig {
                    name: c.name,
                    identifier: c.identifier,
                    level: c.level,
                    action: c.action,
                    enabled: c.enabled,
                })
                .collect(),
            db_base_path: db_base_path.into(),
            last_updated: fragment.last_updated,
        }
    }

    pub fn to_fragment(&self) -> BlocklistFragment {
        BlocklistFragment {
            enabled: self.enabled,
            categories: self
                .categories
                .iter()
                .map(|c| ConfigBlocklistCategory {
                    name: c.name.clone(),
                    identifier: c.identifier.clone(),
                    level: c.level.clone(),
                    action: c.action.clone(),
                    enabled: c.enabled,
                })
                .collect(),
            last_updated: self.last_updated,
        }
    }

    pub fn level(&self, category: BlocklistCategory) -> CategoryLevel {
        match self
            .categories
            .iter()
            .find(|c| c.identifier == category.identifier())
        {
            Some(cfg) => CategoryLevel::from_level_string(&cfg.level, category),
            None => CategoryLevel::Disabled,
        }
    }

    pub fn set_level(&mut self, level: CategoryLevel, category: BlocklistCategory) {
        self.categories
            .retain(|c| c.identifier != category.identifier());
        if level != CategoryLevel::Disabled {
            let (level_str, display_name) = level.to_level_string(category);
            let name = if display_name.is_empty() {
                category.raw_name().to_owned()
            } else {
                format!("{} {display_name}", category.raw_name())
            };
            self.categories
                .push(CategoryConfig::new(name, category.identifier(), level_str));
        }
    }

    /// Compares settings equality ignoring `last_updated`.
    pub fn has_same_configuration_ignoring_last_updated(&self, other: &Self) -> bool {
        self.enabled == other.enabled
            && self.db_base_path == other.db_base_path
            && self.categories == other.categories
    }
}

/// Validates a pair of `(lifecycle_state, session_generation)` reads taken back-to-back.
///
/// Accepts only a stable `Serving` session with `gen > 0` or a stable `Stopped`
/// state with `gen == 0`. Rejects every straddle, `Draining`, `Unknown`, or
/// mismatched pair.
pub const fn admitted_session(
    state1: ResolverLifecycleState,
    gen1: u64,
    state2: ResolverLifecycleState,
    gen2: u64,
) -> Option<u64> {
    if state1 as u8 != state2 as u8 || gen1 != gen2 {
        return None;
    }
    match state1 {
        ResolverLifecycleState::Serving if gen1 > 0 => Some(gen1),
        ResolverLifecycleState::Stopped if gen1 == 0 => Some(0),
        _ => None,
    }
}

/// Categories whose resolved [`CategoryLevel`] changed, in [`BlocklistCategory::ALL`] order.
pub fn changed_categories(
    old: &BlocklistSettings,
    new: &BlocklistSettings,
) -> Vec<BlocklistCategory> {
    BlocklistCategory::ALL
        .into_iter()
        .filter(|&category| old.level(category) != new.level(category))
        .collect()
}

/// Whether a settings transition requires a database refresh when the resolver is running.
pub fn needs_refresh_when_running(old: &BlocklistSettings, new: &BlocklistSettings) -> bool {
    new.enabled && (!old.enabled || !changed_categories(old, new).is_empty())
}

/// Compares two [`BlocklistSettings`] values ignoring `last_updated`.
pub fn has_same_configuration_ignoring_last_updated(
    lhs: &BlocklistSettings,
    rhs: &BlocklistSettings,
) -> bool {
    lhs.has_same_configuration_ignoring_last_updated(rhs)
}

/// Outcome of a single blocklist settings mutation transaction.
#[derive(Debug, Clone, PartialEq)]
pub enum BlocklistSettingsMutation {
    /// `state.json` now holds the transformed settings. Payload is the replaced value.
    Replaced(BlocklistSettings),
    /// The admitted resolver session retired before the write committed.
    SessionRetired,
    /// Transform declined, or the write was refused or failed.
    NotWritten,
}

/// Persistence seam for blocklist settings under `state.json.lock`.
pub trait BlocklistSettingsStore: Send + Sync {
    fn state_file_path(&self) -> &str;
    fn settings(&self) -> BlocklistSettings;
    /// Reconciles the `blocklist` fragment of `state.json`. Returns `true`
    /// only when the core confirmed `"written"` or `"unchanged"`.
    fn bootstrap_settings(&self) -> bool;
    fn mutate(
        &self,
        expected_session: Option<u64>,
        last_updated_policy: LastUpdatedPolicy,
        transform: &dyn Fn(&BlocklistSettings) -> Option<BlocklistSettings>,
    ) -> BlocklistSettingsMutation;
}

type SessionAdmissionChecker = Arc<dyn Fn(u64) -> bool + Send + Sync>;

/// `state.json`-backed implementation of [`BlocklistSettingsStore`], delegating
/// locking, reading, bootstrap, and mutation directly to `macdns-config`.
pub struct StateFileBlocklistSettingsStore {
    state_file: PathBuf,
    state_file_str: String,
    projection_file: PathBuf,
    blocklists_dir: String,
    clock: Arc<dyn AgentClock>,
    session_admission_checker: Option<SessionAdmissionChecker>,
}

impl StateFileBlocklistSettingsStore {
    pub fn new(
        state_file: PathBuf,
        projection_file: PathBuf,
        blocklists_dir: impl Into<String>,
        clock: Arc<dyn AgentClock>,
    ) -> Self {
        let state_file_str = state_file.to_string_lossy().into_owned();
        Self {
            state_file,
            state_file_str,
            projection_file,
            blocklists_dir: blocklists_dir.into(),
            clock,
            session_admission_checker: None,
        }
    }

    pub fn with_session_admission_checker(mut self, checker: SessionAdmissionChecker) -> Self {
        self.session_admission_checker = Some(checker);
        self
    }

    fn default_settings(&self) -> BlocklistSettings {
        BlocklistSettings::default_profile(&self.blocklists_dir)
    }

    fn current_locked(&self) -> Option<BlocklistSettings> {
        match config_blocklist::read(&self.state_file) {
            FragmentRead::Valid(fragment) => Some(BlocklistSettings::from_fragment(
                fragment,
                &self.blocklists_dir,
            )),
            FragmentRead::Missing | FragmentRead::Malformed => Some(self.default_settings()),
            FragmentRead::TooLarge(reason)
            | FragmentRead::InvalidState(reason)
            | FragmentRead::Io(reason) => {
                log::error!("Blocklist settings not saved: unusable state.json: {reason}");
                None
            }
            FragmentRead::IncompatibleSchema(version) => {
                log::error!("Blocklist settings not saved: incompatible schema version {version}");
                None
            }
            FragmentRead::FileTooLarge(bytes) => {
                log::error!("Blocklist settings not saved: state.json too large ({bytes} bytes)");
                None
            }
        }
    }
}

impl BlocklistSettingsStore for StateFileBlocklistSettingsStore {
    fn state_file_path(&self) -> &str {
        &self.state_file_str
    }

    fn settings(&self) -> BlocklistSettings {
        let _lock = match file_lock::acquire(&self.state_file) {
            Ok(guard) => guard,
            Err(error) => {
                log::error!("Failed to acquire state.json.lock for blocklist read: {error}");
                return self.default_settings();
            }
        };
        match config_blocklist::read(&self.state_file) {
            FragmentRead::Valid(fragment) => {
                BlocklistSettings::from_fragment(fragment, &self.blocklists_dir)
            }
            FragmentRead::Malformed => {
                log::warn!(
                    "Persisted blocklist settings are malformed; reporting the default profile"
                );
                self.default_settings()
            }
            FragmentRead::Missing
            | FragmentRead::TooLarge(_)
            | FragmentRead::IncompatibleSchema(_)
            | FragmentRead::InvalidState(_)
            | FragmentRead::FileTooLarge(_)
            | FragmentRead::Io(_) => self.default_settings(),
        }
    }

    fn bootstrap_settings(&self) -> bool {
        let meta = json!({
            "op": "blocklist_bootstrap",
            "state_path": self.state_file_str,
            "legacy_projection_path": self.projection_file.to_string_lossy(),
            "timestamp": self.clock.now_cf_absolute_secs(),
        });
        let meta_text = meta.to_string();
        let Ok(raw) = config_abi::store_json(
            AbiPart::Bytes(meta_text.as_bytes()),
            AbiPart::Absent,
            AbiPart::Absent,
        ) else {
            return false;
        };
        let Ok(envelope) = serde_json::from_str::<Value>(&raw) else {
            return false;
        };
        if envelope["ok"] != json!(true) {
            return false;
        }
        let data = &envelope["data"];
        let succeeded = match data["status"].as_str() {
            Some("written") => {
                let source = data["source"].as_str().unwrap_or("an unknown source");
                log::info!("Reconciled blocklist settings into state.json from {source}");
                true
            }
            Some("unchanged") => true,
            Some("refused_incompatible") => {
                log::debug!(
                    "Keeping blocklist settings: state.json schema is not one this build writes"
                );
                false
            }
            Some(status) => {
                let reason = data["reason"].as_str().unwrap_or("no reason given");
                log::error!("Blocklist settings not bootstrapped ({status}): {reason}");
                false
            }
            None => false,
        };
        if data["legacy_removed"].as_bool() == Some(true) {
            log::info!("Removed blocklist_settings.json: its settings live in state.json");
        }
        succeeded
    }

    fn mutate(
        &self,
        expected_session: Option<u64>,
        last_updated_policy: LastUpdatedPolicy,
        transform: &dyn Fn(&BlocklistSettings) -> Option<BlocklistSettings>,
    ) -> BlocklistSettingsMutation {
        let _guard = match file_lock::acquire(&self.state_file) {
            Ok(guard) => guard,
            Err(error) => {
                log::error!("Blocklist settings transaction refused: state lock failed: {error}");
                return BlocklistSettingsMutation::NotWritten;
            }
        };

        if let Some(session) = expected_session {
            if let Some(checker) = &self.session_admission_checker {
                if !checker(session) {
                    return BlocklistSettingsMutation::SessionRetired;
                }
            }
        }

        let Some(current) = self.current_locked() else {
            return BlocklistSettingsMutation::NotWritten;
        };
        let Some(updated) = transform(&current) else {
            return BlocklistSettingsMutation::NotWritten;
        };

        if let Some(session) = expected_session {
            if let Some(checker) = &self.session_admission_checker {
                if !checker(session) {
                    return BlocklistSettingsMutation::SessionRetired;
                }
            }
        }

        let policy_str = match last_updated_policy {
            LastUpdatedPolicy::PreservePersisted => "preserve_persisted",
            LastUpdatedPolicy::Replace => "replace",
        };
        let meta = json!({
            "op": "blocklist_mutate",
            "state_path": self.state_file_str,
            "timestamp": self.clock.now_cf_absolute_secs(),
            "last_updated_policy": policy_str,
        });
        let meta_text = meta.to_string();
        let Some(fragment_text) =
            json_codec::to_json_text(&updated.to_fragment().to_value(), usize::MAX)
        else {
            log::error!("Blocklist settings not saved: the settings are not a JSON document");
            return BlocklistSettingsMutation::NotWritten;
        };

        let Ok(raw) = config_abi::store_json(
            AbiPart::Bytes(meta_text.as_bytes()),
            AbiPart::Bytes(fragment_text.as_bytes()),
            AbiPart::Absent,
        ) else {
            return BlocklistSettingsMutation::NotWritten;
        };
        let Ok(envelope) = serde_json::from_str::<Value>(&raw) else {
            return BlocklistSettingsMutation::NotWritten;
        };
        if envelope["ok"] != json!(true) {
            return BlocklistSettingsMutation::NotWritten;
        }
        match envelope["data"]["status"].as_str() {
            Some("written" | "unchanged") => BlocklistSettingsMutation::Replaced(current),
            Some("session_retired") => BlocklistSettingsMutation::SessionRetired,
            Some(status) => {
                log::error!("Failed to save blocklist settings: state.json not written ({status})");
                BlocklistSettingsMutation::NotWritten
            }
            None => BlocklistSettingsMutation::NotWritten,
        }
    }
}

/// Result of the synchronous persistence + scheduler-configure phase of a
/// blocklist settings edit.
#[derive(Debug, Clone, PartialEq)]
pub enum StagedBlocklistUpdate {
    /// Persisted and live-applied with no network download required.
    Completed,
    /// Persisted and configured on the scheduler; the caller must run the
    /// download phase behind [`NetworkReadyGate`] and then call
    /// [`BlocklistOrchestrator::finish_staged_refresh`].
    NeedsRefresh {
        previous_settings: BlocklistSettings,
        session_generation: u64,
        is_first_enable: bool,
    },
    /// Rejected (draining/retired session, lock failure, or configure failure).
    Rejected,
}

/// Orchestrates blocklist settings reads, updates, rollbacks, and manual refreshes.
pub struct BlocklistOrchestrator {
    resolver: Arc<dyn BlocklistResolverBackend>,
    store: Arc<dyn BlocklistSettingsStore>,
    blocklists_dir: String,
    network_ready_gate: NetworkReadyGate,
}

impl BlocklistOrchestrator {
    pub fn new(
        resolver: Arc<dyn BlocklistResolverBackend>,
        store: Arc<dyn BlocklistSettingsStore>,
        blocklists_dir: impl Into<String>,
        network_ready_gate: NetworkReadyGate,
    ) -> Self {
        let blocklists_dir = blocklists_dir.into();
        if let Err(err) = std::fs::create_dir_all(&blocklists_dir) {
            log::error!("Failed to create blocklists directory: {err}");
        }
        Self {
            resolver,
            store,
            blocklists_dir,
            network_ready_gate,
        }
    }

    pub fn get_settings(&self) -> BlocklistSettings {
        self.store.settings()
    }

    pub fn bootstrap_settings(&self) -> bool {
        self.store.bootstrap_settings()
    }

    /// Reads `(lifecycle_state, session_generation)` twice and returns the admitted
    /// session generation (or `0` when stably stopped), rejecting straddles and draining.
    pub fn read_admitted_session(&self) -> Option<u64> {
        let s1 = self.resolver.lifecycle_state();
        let g1 = self.resolver.current_session_generation();
        let s2 = self.resolver.lifecycle_state();
        let g2 = self.resolver.current_session_generation();
        admitted_session(s1, g1, s2, g2)
    }

    /// Applies `new_settings` transactionally against the admitted resolver session.
    ///
    /// - When the resolver is stopped, persists and reloads without forcing a download.
    /// - On first enable or category changes while running, waits behind [`NetworkReadyGate`]
    ///   before invoking `force_blocklist_update`, rolling back if a selected list failed
    ///   to load (unless the session retired).
    pub async fn update_settings(
        &self,
        new_settings: BlocklistSettings,
        reload_after_update: bool,
    ) -> bool {
        self.update_settings_for_session(new_settings, reload_after_update, None, true)
            .await
    }

    /// Applies `new_settings` transactionally against the admitted resolver session,
    /// optionally requiring the admitted session to equal `required_session`.
    ///
    /// When a caller chose an ungated stopped-resolver path (`required_session == Some(0)`),
    /// a concurrent startup that moved the resolver to a serving session (`> 0`) is rejected
    /// rather than admitted against the new session. When `allow_refresh` is `false`, any
    /// mutation that would require a network download rolls back rather than bypassing the
    /// network-ready gate.
    pub async fn update_settings_for_session(
        &self,
        new_settings: BlocklistSettings,
        reload_after_update: bool,
        required_session: Option<u64>,
        allow_refresh: bool,
    ) -> bool {
        match self.stage_settings_update(
            new_settings.clone(),
            reload_after_update,
            required_session,
        ) {
            StagedBlocklistUpdate::Completed => true,
            StagedBlocklistUpdate::Rejected => false,
            StagedBlocklistUpdate::NeedsRefresh {
                previous_settings,
                session_generation,
                is_first_enable,
            } => {
                if !allow_refresh {
                    log::info!(
                        "Blocklist edit requires network refresh but caller disallowed refresh; rolling back"
                    );
                    self.rollback(&new_settings, &previous_settings, Some(session_generation));
                    return false;
                }
                self.finish_staged_refresh(
                    new_settings,
                    previous_settings,
                    session_generation,
                    reload_after_update,
                    is_first_enable,
                )
                .await
            }
        }
    }

    /// Synchronous Phase 1 of a blocklist settings update: persists `new_settings`
    /// under `state.json.lock` and configures the live scheduler BEFORE waiting on
    /// [`NetworkReadyGate`], so a subsequent edit (for example Disable) always
    /// observes and supersedes this edit in arrival order.
    pub fn stage_settings_update(
        &self,
        new_settings: BlocklistSettings,
        reload_after_update: bool,
        required_session: Option<u64>,
    ) -> StagedBlocklistUpdate {
        let Some(session_generation) = self.read_admitted_session() else {
            log::info!(
                "Blocklist settings update rejected: resolver session is draining or changing"
            );
            return StagedBlocklistUpdate::Rejected;
        };
        if let Some(required) = required_session {
            if session_generation != required {
                log::info!(
                    "Blocklist settings update rejected: admitted session {session_generation} does not match required session {required}"
                );
                return StagedBlocklistUpdate::Rejected;
            }
        }

        let old_settings = match self.store.mutate(
            self.resolver.core_admission_session(session_generation),
            LastUpdatedPolicy::PreservePersisted,
            &|_| Some(new_settings.clone()),
        ) {
            BlocklistSettingsMutation::Replaced(previous) => previous,
            BlocklistSettingsMutation::SessionRetired => {
                log::info!(
                    "Blocklist settings update rejected: resolver session {session_generation} retired while it waited"
                );
                return StagedBlocklistUpdate::Rejected;
            }
            BlocklistSettingsMutation::NotWritten => return StagedBlocklistUpdate::Rejected,
        };

        match self.resolver.configure_blocklist(
            self.store.state_file_path(),
            Some(&self.blocklists_dir),
            session_generation,
        ) {
            SessionBlocklistApplyResult::Applied => {}
            SessionBlocklistApplyResult::SessionRetired => {
                log::info!(
                    "Blocklist configure skipped: resolver session {session_generation} retired"
                );
                return StagedBlocklistUpdate::Rejected;
            }
            SessionBlocklistApplyResult::Failed => {
                log::error!(
                    "resolver: configureBlocklist failed during updateSettings — scheduler still running with previous category selection"
                );
                self.rollback(&new_settings, &old_settings, Some(session_generation));
                return StagedBlocklistUpdate::Rejected;
            }
        }

        if new_settings.enabled {
            if session_generation == 0 || !self.resolver.is_running() {
                log::info!(
                    "Blocklist settings saved while the resolver is stopped — lists download on the next service start"
                );
                return if self.complete_settings_update(
                    &new_settings,
                    &old_settings,
                    session_generation,
                    reload_after_update,
                ) {
                    StagedBlocklistUpdate::Completed
                } else {
                    StagedBlocklistUpdate::Rejected
                };
            }

            if !old_settings.enabled {
                return StagedBlocklistUpdate::NeedsRefresh {
                    previous_settings: old_settings,
                    session_generation,
                    is_first_enable: true,
                };
            }

            let changed = changed_categories(&old_settings, &new_settings);
            if !changed.is_empty() {
                log::info!(
                    "Updating {} changed categories, fetching new DBs",
                    changed.len()
                );
                return StagedBlocklistUpdate::NeedsRefresh {
                    previous_settings: old_settings,
                    session_generation,
                    is_first_enable: false,
                };
            }
        }

        if self.complete_settings_update(
            &new_settings,
            &old_settings,
            session_generation,
            reload_after_update,
        ) {
            StagedBlocklistUpdate::Completed
        } else {
            StagedBlocklistUpdate::Rejected
        }
    }

    /// Phase 2 of a staged blocklist settings update: runs the gated download
    /// refresh, rolls back on load failure only if `state.json` still holds
    /// `new_settings`, and reloads when requested. If a newer edit already
    /// superseded `new_settings` before or during the refresh, skips without
    /// overwriting the newer settings.
    pub async fn finish_staged_refresh(
        &self,
        new_settings: BlocklistSettings,
        previous_settings: BlocklistSettings,
        session_generation: u64,
        reload_after_update: bool,
        is_first_enable: bool,
    ) -> bool {
        let store = Arc::clone(&self.store);
        let resolver = Arc::clone(&self.resolver);
        let expected_after_gate = new_settings.clone();
        let gated = self
            .network_ready_gate
            .run(|| async move {
                tokio::task::spawn_blocking(move || {
                    let current = store.settings();
                    if !current.has_same_configuration_ignoring_last_updated(&expected_after_gate) {
                        return None;
                    }
                    if !is_first_enable && !current.enabled {
                        return Some(SessionBlocklistUpdateResult::Failed);
                    }
                    Some(resolver.force_blocklist_update(session_generation))
                })
                .await
                .unwrap_or(Some(SessionBlocklistUpdateResult::Failed))
            })
            .await;

        let Some(result) = gated else {
            log::info!(
                "Blocklist refresh skipped: settings changed before network-ready refresh ran"
            );
            return false;
        };
        if result.is_session_retired() {
            log::info!("Blocklist refresh ignored: resolver session {session_generation} retired");
            return false;
        }
        if !result.selection_loaded() {
            if is_first_enable {
                log::error!("Blocklist enable rolled back: a selected list is not loaded");
            } else {
                log::error!("Blocklist category change rolled back: a selected list is not loaded");
            }
            self.rollback(&new_settings, &previous_settings, Some(session_generation));
            return false;
        }
        if !self
            .store
            .settings()
            .has_same_configuration_ignoring_last_updated(&new_settings)
        {
            log::info!(
                "Blocklist refresh superseded: settings changed while refresh was in flight"
            );
            return false;
        }
        self.complete_settings_update(
            &new_settings,
            &previous_settings,
            session_generation,
            reload_after_update,
        )
    }

    /// Rolls `state.json` back to `previous_settings` only if the persisted
    /// configuration still matches `expected_current_settings` (ignoring `last_updated`).
    pub fn rollback(
        &self,
        expected_current_settings: &BlocklistSettings,
        previous_settings: &BlocklistSettings,
        expected_session: Option<u64>,
    ) -> bool {
        let Some(session_generation) = expected_session.or_else(|| self.read_admitted_session())
        else {
            log::info!("Blocklist rollback skipped: resolver session is draining or changing");
            return false;
        };

        let outcome = self.store.mutate(
            self.resolver.core_admission_session(session_generation),
            LastUpdatedPolicy::Replace,
            &|current| {
                if current.has_same_configuration_ignoring_last_updated(expected_current_settings) {
                    Some(previous_settings.clone())
                } else {
                    log::warn!(
                        "Skipping stale blocklist rollback because settings changed after failure"
                    );
                    None
                }
            },
        );

        match outcome {
            BlocklistSettingsMutation::Replaced(_) => {
                self.reconfigure_after_rollback(session_generation)
            }
            BlocklistSettingsMutation::SessionRetired => {
                log::info!(
                    "Blocklist rollback skipped: resolver session {session_generation} retired"
                );
                false
            }
            BlocklistSettingsMutation::NotWritten => false,
        }
    }

    /// Manual "Update Now" refresh behind [`NetworkReadyGate`].
    pub async fn force_update(&self) -> bool {
        let expected_session = self.resolver.current_session_generation();
        self.force_update_for_session(expected_session).await
    }

    pub async fn force_update_for_session(&self, expected_session: u64) -> bool {
        self.refresh_databases(expected_session).await.refreshed()
    }

    fn complete_settings_update(
        &self,
        new_settings: &BlocklistSettings,
        old_settings: &BlocklistSettings,
        expected_session: u64,
        reload_after_update: bool,
    ) -> bool {
        if !reload_after_update {
            return true;
        }
        match self.resolver.reload_blocklist(
            Some(self.store.state_file_path()),
            Some(&self.blocklists_dir),
            expected_session,
        ) {
            SessionBlocklistApplyResult::Applied => true,
            SessionBlocklistApplyResult::SessionRetired => {
                log::info!("Blocklist reload skipped: resolver session {expected_session} retired");
                false
            }
            SessionBlocklistApplyResult::Failed => {
                log::error!("Blocklist settings rolled back: the resolver could not reload them");
                self.rollback(new_settings, old_settings, Some(expected_session));
                false
            }
        }
    }

    fn reconfigure_after_rollback(&self, expected_session: u64) -> bool {
        match self.resolver.configure_blocklist(
            self.store.state_file_path(),
            Some(&self.blocklists_dir),
            expected_session,
        ) {
            SessionBlocklistApplyResult::Applied => true,
            SessionBlocklistApplyResult::SessionRetired => {
                log::info!(
                    "Blocklist rollback reconfigure skipped: resolver session {expected_session} retired"
                );
                false
            }
            SessionBlocklistApplyResult::Failed => {
                log::error!("resolver: configureBlocklist failed during blocklist rollback");
                false
            }
        }
    }

    async fn refresh_databases(&self, expected_session: u64) -> SessionBlocklistUpdateResult {
        if !self.get_settings().enabled {
            return SessionBlocklistUpdateResult::Failed;
        }
        self.run_gated_force_update(expected_session).await
    }

    async fn run_gated_force_update(&self, expected_session: u64) -> SessionBlocklistUpdateResult {
        let resolver = Arc::clone(&self.resolver);
        self.network_ready_gate
            .run(|| async move {
                tokio::task::spawn_blocking(move || {
                    resolver.force_blocklist_update(expected_session)
                })
                .await
                .unwrap_or(SessionBlocklistUpdateResult::Failed)
            })
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{SystemAgentClock, APPLE_REFERENCE_DATE_EPOCH_OFFSET};
    use macdns_config::state_file::{self, StateRead};
    use macdns_config::store_revision;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use tempfile::TempDir;

    struct AcceptingResolver;

    impl BlocklistResolverBackend for AcceptingResolver {
        fn is_running(&self) -> bool {
            true
        }
        fn lifecycle_state(&self) -> ResolverLifecycleState {
            ResolverLifecycleState::Serving
        }
        fn current_session_generation(&self) -> u64 {
            1
        }
        fn configure_blocklist(
            &self,
            _state_file: &str,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }
        fn reload_blocklist(
            &self,
            _state_file: Option<&str>,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }
        fn force_blocklist_update(&self, _expected_session: u64) -> SessionBlocklistUpdateResult {
            SessionBlocklistUpdateResult::Unchanged
        }
        fn core_admission_session(&self, _session: u64) -> Option<u64> {
            None
        }
    }

    struct StoppedResolver {
        refreshes: AtomicUsize,
        reloads: AtomicUsize,
        configures: AtomicUsize,
    }

    impl StoppedResolver {
        fn new() -> Self {
            Self {
                refreshes: AtomicUsize::new(0),
                reloads: AtomicUsize::new(0),
                configures: AtomicUsize::new(0),
            }
        }
    }

    impl BlocklistResolverBackend for StoppedResolver {
        fn is_running(&self) -> bool {
            false
        }
        fn lifecycle_state(&self) -> ResolverLifecycleState {
            ResolverLifecycleState::Stopped
        }
        fn current_session_generation(&self) -> u64 {
            0
        }
        fn configure_blocklist(
            &self,
            _state_file: &str,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            self.configures.fetch_add(1, Ordering::SeqCst);
            SessionBlocklistApplyResult::Applied
        }
        fn reload_blocklist(
            &self,
            _state_file: Option<&str>,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            self.reloads.fetch_add(1, Ordering::SeqCst);
            SessionBlocklistApplyResult::Applied
        }
        fn force_blocklist_update(&self, _expected_session: u64) -> SessionBlocklistUpdateResult {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            SessionBlocklistUpdateResult::Failed
        }
        fn core_admission_session(&self, _session: u64) -> Option<u64> {
            None
        }
    }

    struct RunningResolver {
        refreshes: AtomicUsize,
        refresh_result: SessionBlocklistUpdateResult,
    }

    impl RunningResolver {
        fn new(refresh_result: SessionBlocklistUpdateResult) -> Self {
            Self {
                refreshes: AtomicUsize::new(0),
                refresh_result,
            }
        }
    }

    impl BlocklistResolverBackend for RunningResolver {
        fn is_running(&self) -> bool {
            true
        }
        fn lifecycle_state(&self) -> ResolverLifecycleState {
            ResolverLifecycleState::Serving
        }
        fn current_session_generation(&self) -> u64 {
            1
        }
        fn configure_blocklist(
            &self,
            _state_file: &str,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }
        fn reload_blocklist(
            &self,
            _state_file: Option<&str>,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            SessionBlocklistApplyResult::Applied
        }
        fn force_blocklist_update(&self, _expected_session: u64) -> SessionBlocklistUpdateResult {
            self.refreshes.fetch_add(1, Ordering::SeqCst);
            self.refresh_result
        }
        fn core_admission_session(&self, _session: u64) -> Option<u64> {
            None
        }
    }

    struct TestEnv {
        _dir: TempDir,
        store: Arc<StateFileBlocklistSettingsStore>,
        orch: BlocklistOrchestrator,
        state_file: PathBuf,
        projection_file: PathBuf,
        blocklists_dir: String,
    }

    impl TestEnv {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let state_file = dir.path().join("state.json");
            let projection_file = dir.path().join("blocklist_settings.json");
            let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
            let store = Arc::new(StateFileBlocklistSettingsStore::new(
                state_file.clone(),
                projection_file.clone(),
                blocklists_dir.clone(),
                Arc::new(SystemAgentClock),
            ));
            let orch = BlocklistOrchestrator::new(
                Arc::new(AcceptingResolver),
                Arc::clone(&store) as Arc<dyn BlocklistSettingsStore>,
                blocklists_dir.clone(),
                NetworkReadyGate::already_ready(),
            );
            Self {
                _dir: dir,
                store,
                orch,
                state_file,
                projection_file,
                blocklists_dir,
            }
        }

        fn seed(&self, settings: &BlocklistSettings) {
            let outcome = self
                .store
                .mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| {
                    Some(settings.clone())
                });
            assert!(matches!(outcome, BlocklistSettingsMutation::Replaced(_)));
        }

        fn persisted(&self) -> BlocklistSettings {
            match config_blocklist::read(&self.state_file) {
                FragmentRead::Valid(frag) => {
                    BlocklistSettings::from_fragment(frag, &self.blocklists_dir)
                }
                other => panic!("expected valid blocklist fragment, got {other:?}"),
            }
        }

        fn revision(&self) -> i64 {
            match state_file::read(&self.state_file) {
                StateRead::Valid(doc) => store_revision::revision(&doc),
                other => panic!("expected valid state.json, got {other:?}"),
            }
        }
    }

    fn ads_settings(dir: &str) -> BlocklistSettings {
        BlocklistSettings {
            enabled: true,
            categories: vec![CategoryConfig::new(
                "Ads & Tracking Normal",
                "ads_tracking",
                "multi",
            )],
            db_base_path: dir.to_owned(),
            last_updated: None,
        }
    }

    fn malware_settings(dir: &str) -> BlocklistSettings {
        BlocklistSettings {
            enabled: true,
            categories: vec![CategoryConfig::new(
                "Malware & Security Pro",
                "malware_security",
                "tif.medium",
            )],
            db_base_path: dir.to_owned(),
            last_updated: None,
        }
    }

    fn disabled_settings(dir: &str) -> BlocklistSettings {
        BlocklistSettings {
            enabled: false,
            categories: Vec::new(),
            db_base_path: dir.to_owned(),
            last_updated: None,
        }
    }

    fn enabled_level(dir: &str, level: &str) -> BlocklistSettings {
        BlocklistSettings {
            enabled: true,
            categories: vec![CategoryConfig::new("Ads & Tracking", "ads_tracking", level)],
            db_base_path: dir.to_owned(),
            last_updated: None,
        }
    }

    fn unix_to_cf(unix_secs: f64) -> f64 {
        unix_secs - APPLE_REFERENCE_DATE_EPOCH_OFFSET
    }

    // === 13 cases ported from BlocklistSettingsTransactionPolicyTests.swift ===

    #[test]
    fn bootstrap_persists_enabled_default_profile_when_settings_are_missing() {
        for has_existing_state in [false, true] {
            let env = TestEnv::new();
            if has_existing_state {
                std::fs::write(&env.state_file, r#"{"isEnabled":false,"configRevision":1}"#)
                    .unwrap();
            }

            env.store.bootstrap_settings();

            let settings = env.persisted();
            assert!(settings.enabled);
            assert_eq!(
                settings.level(BlocklistCategory::AdsTracking),
                CategoryLevel::Normal
            );
            assert_eq!(
                settings.level(BlocklistCategory::MalwareSecurity),
                CategoryLevel::Pro
            );
            assert_eq!(
                settings.level(BlocklistCategory::AdultContent),
                CategoryLevel::Light
            );
            assert_eq!(
                settings.level(BlocklistCategory::Gambling),
                CategoryLevel::Pro
            );
            assert_eq!(
                settings.level(BlocklistCategory::SocialMedia),
                CategoryLevel::Disabled
            );
            assert_eq!(
                settings.level(BlocklistCategory::Miscellaneous),
                CategoryLevel::Light
            );
            assert_eq!(settings.categories.len(), 5);
            assert!(settings
                .categories
                .iter()
                .all(|c| c.enabled && c.action == "null"));
            assert_eq!(settings.db_base_path, env.blocklists_dir);
            assert_eq!(env.store.settings(), settings);

            if has_existing_state {
                let StateRead::Valid(doc) = state_file::read(&env.state_file) else {
                    panic!("state.json readable");
                };
                assert_eq!(
                    doc.get("isEnabled"),
                    Some(&json_codec::RawJsonValue::Bool(false))
                );
            }

            let rev_after = env.revision();
            env.store.bootstrap_settings();
            assert_eq!(env.persisted(), settings);
            assert_eq!(env.revision(), rev_after);
        }
    }

    #[test]
    fn bootstrap_preserves_saved_disabled_profiles() {
        let cases = [
            vec![CategoryConfig::new(
                "Ads & Tracking Light",
                "ads_tracking",
                "light",
            )],
            Vec::new(),
        ];
        for categories in cases {
            let env = TestEnv::new();
            let saved = BlocklistSettings {
                enabled: false,
                categories,
                db_base_path: env.blocklists_dir.clone(),
                last_updated: None,
            };
            env.seed(&saved);

            env.store.bootstrap_settings();

            assert_eq!(env.store.settings(), saved);
            assert_eq!(env.persisted(), saved);
        }
    }

    #[test]
    fn new_categories_use_null_blocking_after_changing_level() {
        let mut settings = BlocklistSettings::default_profile("/unused");
        assert!(settings.categories.iter().all(|c| c.action == "null"));

        settings.set_level(CategoryLevel::Pro, BlocklistCategory::AdsTracking);

        assert!(settings.categories.iter().all(|c| c.action == "null"));
    }

    #[test]
    fn bootstrap_normalizes_nxdomain_actions_idempotently_without_changing_other_settings() {
        let env = TestEnv::new();
        let mut legacy = ads_settings(&env.blocklists_dir);
        legacy.enabled = false;
        legacy.categories[0].action = "nxdomain".to_owned();
        legacy.categories[0].enabled = false;
        for action in ["NXDOMAIN", "localhost", "192.0.2.1", "2001:db8::1", "null"] {
            legacy.categories.push(CategoryConfig::with_action(
                action, action, "multi", action, true,
            ));
        }
        legacy.last_updated = Some(unix_to_cf(1_000.0));

        // Write state.json with customZones, isEnabled=true, and legacy blocklist fragment.
        let mut state_doc = json!({
            "configRevision": 2,
            "isEnabled": true,
            "customZones": [{
                "id": "550e8400-e29b-41d4-a716-446655440000",
                "domain": "corp.example",
                "forwardIP": "10.0.0.53",
                "enabled": true,
            }],
        });
        let frag_json: Value = serde_json::from_str(
            &json_codec::to_json_text(&legacy.to_fragment().to_value(), usize::MAX).unwrap(),
        )
        .unwrap();
        state_doc["blocklist"] = frag_json;
        std::fs::write(&env.state_file, state_doc.to_string()).unwrap();

        let rev_before = env.revision();
        let mut expected = legacy.clone();
        expected.categories[0].action = "null".to_owned();
        expected.categories[1].action = "null".to_owned();

        env.store.bootstrap_settings();

        assert_eq!(env.store.settings(), expected);
        assert_eq!(env.persisted(), expected);
        assert_eq!(env.revision(), rev_before + 1);

        let StateRead::Valid(doc) = state_file::read(&env.state_file) else {
            panic!("state.json readable");
        };
        assert_eq!(
            doc.get("isEnabled"),
            Some(&json_codec::RawJsonValue::Bool(true))
        );
        assert!(doc.get("customZones").is_some());

        // Second bootstrap is idempotent.
        env.store.bootstrap_settings();
        assert_eq!(env.store.settings(), expected);
        assert_eq!(env.persisted(), expected);
        assert_eq!(env.revision(), rev_before + 1);
    }

    #[test]
    fn refresh_timestamp_keeps_categories_written_by_another_process() {
        let env = TestEnv::new();
        env.seed(&ads_settings(&env.blocklists_dir));

        // Another writer (App fallback) updates categories in state.json.
        let fallback_settings = malware_settings(&env.blocklists_dir);
        env.seed(&fallback_settings);
        let fallback_rev = env.revision();

        let stamp = unix_to_cf(1_000.0);
        let stamped = config_blocklist::stamp_last_updated(&env.state_file, stamp, stamp);
        assert!(matches!(
            stamped,
            config_blocklist::MutateOutcome::Written { .. }
        ));

        let mut expected = fallback_settings;
        expected.last_updated = Some(stamp);
        assert_eq!(env.orch.get_settings(), expected);
        assert_eq!(env.persisted(), expected);
        assert_eq!(env.revision(), fallback_rev + 1);
    }

    #[test]
    fn fallback_save_keeps_the_zones_the_agent_persisted() {
        let env = TestEnv::new();
        let doc = json!({
            "configRevision": 1,
            "isEnabled": true,
            "customZones": [{
                "id": "550e8400-e29b-41d4-a716-446655440000",
                "domain": "corp.example",
                "forwardIP": "10.0.0.53",
                "enabled": true,
            }],
        });
        std::fs::write(&env.state_file, doc.to_string()).unwrap();
        env.seed(&ads_settings(&env.blocklists_dir));

        let stamp = unix_to_cf(2_000.0);
        let stamped = config_blocklist::stamp_last_updated(&env.state_file, stamp, stamp);
        assert!(matches!(
            stamped,
            config_blocklist::MutateOutcome::Written { .. }
        ));

        let StateRead::Valid(loaded) = state_file::read(&env.state_file) else {
            panic!("state.json readable");
        };
        let Some(json_codec::RawJsonValue::Array(zones)) = loaded.get("customZones") else {
            panic!("customZones missing");
        };
        assert_eq!(zones.len(), 1);
        assert_eq!(
            zones[0]
                .as_object()
                .unwrap()
                .get("domain")
                .unwrap()
                .as_str(),
            Some("corp.example")
        );
        assert_eq!(env.orch.get_settings().last_updated, Some(stamp));
    }

    #[test]
    fn bootstrap_ignores_a_projection_the_document_does_not_hold() {
        let env = TestEnv::new();
        let legacy_json = serde_json::to_vec(&malware_settings(&env.blocklists_dir)).unwrap();
        std::fs::write(&env.projection_file, legacy_json).unwrap();

        env.store.bootstrap_settings();

        let settings = env.store.settings();
        assert_eq!(
            settings,
            BlocklistSettings::default_profile(&env.blocklists_dir)
        );
        assert_eq!(env.persisted(), settings);
    }

    #[test]
    fn bootstrap_keeps_the_projection_of_a_future_schema() {
        let env = TestEnv::new();
        let state_text = r#"{"schemaVersion":2,"isEnabled":true,"blocklist":{"enabled":true,"categories":[{"name":"Malware","identifier":"malware_security","level":"tif.medium","action":"null","enabled":true}]}}"#;
        std::fs::write(&env.state_file, state_text).unwrap();
        let projection = serde_json::to_vec(&ads_settings(&env.blocklists_dir)).unwrap();
        std::fs::write(&env.projection_file, &projection).unwrap();

        env.store.bootstrap_settings();

        assert_eq!(std::fs::read(&env.projection_file).unwrap(), projection);
        assert_eq!(
            std::fs::read_to_string(&env.state_file).unwrap(),
            state_text
        );
    }

    #[test]
    fn bootstrap_never_publishes_a_blocklist_above_the_core_limits() {
        let env = TestEnv::new();
        let categories: Vec<Value> = (0..=128)
            .map(|i| {
                json!({
                    "name": format!("Category {i}"),
                    "identifier": format!("category_{i}"),
                    "level": "multi",
                    "action": "null",
                    "enabled": true,
                })
            })
            .collect();
        let state_text = json!({
            "isEnabled": true,
            "blocklist": {
                "enabled": true,
                "categories": categories,
            }
        })
        .to_string();
        std::fs::write(&env.state_file, &state_text).unwrap();
        let projection = serde_json::to_vec(&ads_settings(&env.blocklists_dir)).unwrap();
        std::fs::write(&env.projection_file, &projection).unwrap();

        env.store.bootstrap_settings();

        assert_eq!(std::fs::read(&env.projection_file).unwrap(), projection);
        assert_eq!(
            std::fs::read_to_string(&env.state_file).unwrap(),
            state_text
        );
    }

    #[test]
    fn bootstrap_keeps_unknown_blocklist_members_and_the_revision() {
        let env = TestEnv::new();
        let text = r#"{"configRevision":7,"isEnabled":true,"blocklist":{"enabled":true,"futurePolicy":17,"categories":[{"name":"Malware & Security Pro","identifier":"malware_security","level":"tif.medium","action":"null","enabled":true}]}}"#;
        std::fs::write(&env.state_file, text).unwrap();
        let projection = serde_json::to_vec(&ads_settings(&env.blocklists_dir)).unwrap();
        std::fs::write(&env.projection_file, projection).unwrap();

        env.store.bootstrap_settings();

        assert_eq!(std::fs::read_to_string(&env.state_file).unwrap(), text);
        assert_eq!(env.revision(), 7);
        assert_eq!(
            env.store
                .settings()
                .categories
                .iter()
                .map(|c| c.identifier.as_str())
                .collect::<Vec<_>>(),
            vec!["malware_security"]
        );
        assert!(!env.projection_file.exists());
    }

    #[test]
    fn bootstrap_never_replaces_a_blocklist_holding_a_number_beyond_f64() {
        let env = TestEnv::new();
        let text = r#"{"configRevision":3,"isEnabled":true,"blocklist":{"enabled":true,"categories":[{"name":"Malware & Security Pro","identifier":"malware_security","level":"tif.medium","action":"null","enabled":true}],"last_updated":1e310}}"#;
        std::fs::write(&env.state_file, text).unwrap();
        let projection = serde_json::to_vec(&malware_settings(&env.blocklists_dir)).unwrap();
        std::fs::write(&env.projection_file, projection).unwrap();

        env.store.bootstrap_settings();

        assert_eq!(std::fs::read_to_string(&env.state_file).unwrap(), text);
        assert!(!env.projection_file.exists());
    }

    #[test]
    fn blocklist_save_does_not_pin_doh_blocking_of_a_state_without_the_key() {
        let env = TestEnv::new();
        std::fs::write(&env.state_file, r#"{"isEnabled": true}"#).unwrap();

        env.seed(&ads_settings(&env.blocklists_dir));

        let StateRead::Valid(doc) = state_file::read(&env.state_file) else {
            panic!("state.json readable");
        };
        assert!(doc.get("blockDohDotEnabled").is_none());
    }

    #[test]
    fn blocklist_save_without_state_file_does_not_pin_doh_blocking() {
        let env = TestEnv::new();
        env.seed(&ads_settings(&env.blocklists_dir));

        let StateRead::Valid(doc) = state_file::read(&env.state_file) else {
            panic!("state.json created");
        };
        assert!(doc.get("blockDohDotEnabled").is_none());
    }

    // === 9 cases ported from BlocklistStoppedResolverPolicyTests.swift ===

    fn make_stopped_env(
        resolver: Arc<dyn BlocklistResolverBackend>,
        initial: BlocklistSettings,
    ) -> (
        TempDir,
        Arc<StateFileBlocklistSettingsStore>,
        BlocklistOrchestrator,
        String,
    ) {
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let store = Arc::new(StateFileBlocklistSettingsStore::new(
            state_file,
            projection_file,
            blocklists_dir.clone(),
            Arc::new(SystemAgentClock),
        ));
        let seeded = store.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| {
            Some(initial.clone())
        });
        assert!(matches!(seeded, BlocklistSettingsMutation::Replaced(_)));
        let orch = BlocklistOrchestrator::new(
            resolver,
            Arc::clone(&store) as Arc<dyn BlocklistSettingsStore>,
            blocklists_dir.clone(),
            NetworkReadyGate::already_ready(),
        );
        (dir, store, orch, blocklists_dir)
    }

    #[tokio::test]
    async fn first_enable_with_stopped_resolver_persists_without_refresh() {
        let resolver = Arc::new(StoppedResolver::new());
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            disabled_settings(&blocklists_dir),
        );
        let new_settings = enabled_level(&dir_path, "multi");

        assert!(orch.update_settings(new_settings.clone(), true).await);
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 0);
        assert_eq!(resolver.configures.load(Ordering::SeqCst), 1);
        assert_eq!(resolver.reloads.load(Ordering::SeqCst), 1);
        assert_eq!(store.settings(), new_settings);
    }

    #[tokio::test]
    async fn category_change_with_stopped_resolver_persists_without_refresh() {
        let resolver = Arc::new(StoppedResolver::new());
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            enabled_level(&blocklists_dir, "multi"),
        );
        let new_settings = enabled_level(&dir_path, "pro");

        assert!(orch.update_settings(new_settings.clone(), true).await);
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 0);
        assert_eq!(store.settings(), new_settings);
    }

    #[tokio::test]
    async fn first_enable_rolls_back_when_a_selected_list_is_not_loaded() {
        let resolver = Arc::new(RunningResolver::new(SessionBlocklistUpdateResult::Failed));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            disabled_settings(&blocklists_dir),
        );
        let previous = disabled_settings(&dir_path);

        assert!(
            !orch
                .update_settings(enabled_level(&dir_path, "multi"), true)
                .await
        );
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(store.settings(), previous);
    }

    #[tokio::test]
    async fn category_change_rolls_back_when_a_selected_list_is_not_loaded() {
        let resolver = Arc::new(RunningResolver::new(SessionBlocklistUpdateResult::Failed));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            enabled_level(&blocklists_dir, "multi"),
        );
        let previous = enabled_level(&dir_path, "multi");

        assert!(
            !orch
                .update_settings(enabled_level(&dir_path, "pro"), true)
                .await
        );
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(store.settings(), previous);
    }

    #[tokio::test]
    async fn first_enable_keeps_selection_when_selected_lists_are_loaded_but_stale() {
        let resolver = Arc::new(RunningResolver::new(
            SessionBlocklistUpdateResult::LoadedStale,
        ));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            disabled_settings(&blocklists_dir),
        );
        let new_settings = enabled_level(&dir_path, "multi");

        assert!(orch.update_settings(new_settings.clone(), true).await);
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(store.settings(), new_settings);
    }

    #[tokio::test]
    async fn category_change_keeps_selection_when_selected_lists_are_loaded_but_stale() {
        let resolver = Arc::new(RunningResolver::new(
            SessionBlocklistUpdateResult::LoadedStale,
        ));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            enabled_level(&blocklists_dir, "multi"),
        );
        let new_settings = enabled_level(&dir_path, "pro");

        assert!(orch.update_settings(new_settings.clone(), true).await);
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(store.settings(), new_settings);
    }

    #[tokio::test]
    async fn update_now_fails_when_selected_lists_are_loaded_but_stale() {
        let resolver = Arc::new(RunningResolver::new(
            SessionBlocklistUpdateResult::LoadedStale,
        ));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            enabled_level(&blocklists_dir, "multi"),
        );
        let expected = enabled_level(&dir_path, "multi");

        assert!(!orch.force_update().await);
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
        assert_eq!(store.settings(), expected);
    }

    #[tokio::test]
    async fn update_now_succeeds_when_selected_lists_were_refreshed() {
        let resolver = Arc::new(RunningResolver::new(
            SessionBlocklistUpdateResult::Unchanged,
        ));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, _store, orch, _dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            enabled_level(&blocklists_dir, "multi"),
        );

        assert!(orch.force_update().await);
    }

    #[test]
    fn forced_refresh_status_codes_map_to_results() {
        assert_eq!(
            SessionBlocklistUpdateResult::from_status_code(1),
            SessionBlocklistUpdateResult::Changed
        );
        assert_eq!(
            SessionBlocklistUpdateResult::from_status_code(0),
            SessionBlocklistUpdateResult::Unchanged
        );
        assert_eq!(
            SessionBlocklistUpdateResult::from_status_code(2),
            SessionBlocklistUpdateResult::LoadedStale
        );
        assert_eq!(
            SessionBlocklistUpdateResult::from_status_code(3),
            SessionBlocklistUpdateResult::SessionRetired
        );
        assert_eq!(
            SessionBlocklistUpdateResult::from_status_code(-1),
            SessionBlocklistUpdateResult::Failed
        );
        assert_eq!(
            SessionBlocklistUpdateResult::from_status_code(4),
            SessionBlocklistUpdateResult::Failed
        );
    }

    // === 1 case ported from BlocklistLateReplyTests.swift ===

    #[tokio::test]
    async fn timeout_then_agent_rollback_refreshes_the_displayed_settings() {
        struct DelayedFailingResolver {
            started: Arc<tokio::sync::Notify>,
            release_rx: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
        }

        impl BlocklistResolverBackend for DelayedFailingResolver {
            fn is_running(&self) -> bool {
                true
            }
            fn lifecycle_state(&self) -> ResolverLifecycleState {
                ResolverLifecycleState::Serving
            }
            fn current_session_generation(&self) -> u64 {
                1
            }
            fn configure_blocklist(
                &self,
                _state_file: &str,
                _blocklists_dir: Option<&str>,
                _expected_session: u64,
            ) -> SessionBlocklistApplyResult {
                SessionBlocklistApplyResult::Applied
            }
            fn reload_blocklist(
                &self,
                _state_file: Option<&str>,
                _blocklists_dir: Option<&str>,
                _expected_session: u64,
            ) -> SessionBlocklistApplyResult {
                SessionBlocklistApplyResult::Applied
            }
            fn force_blocklist_update(
                &self,
                _expected_session: u64,
            ) -> SessionBlocklistUpdateResult {
                self.started.notify_one();
                if let Some(rx) = self.release_rx.lock().unwrap().take() {
                    let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
                }
                SessionBlocklistUpdateResult::Failed
            }
            fn core_admission_session(&self, _session: u64) -> Option<u64> {
                None
            }
        }

        let started = Arc::new(tokio::sync::Notify::new());
        let (tx, rx) = std::sync::mpsc::channel();
        let resolver = Arc::new(DelayedFailingResolver {
            started: Arc::clone(&started),
            release_rx: Mutex::new(Some(rx)),
        });

        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, _store, orch, dir_path) =
            make_stopped_env(resolver, disabled_settings(&blocklists_dir));
        let orch = Arc::new(orch);
        let previous = disabled_settings(&dir_path);
        let mut changed = previous.clone();
        changed.enabled = true;

        let orch_task = Arc::clone(&orch);
        let update_handle =
            tokio::spawn(async move { orch_task.update_settings(changed, true).await });

        started.notified().await;
        // Agent persisted the selection before the download finished.
        assert!(orch.get_settings().enabled);

        // Simulate caller deadline expiring while refresh is still in flight.
        let displayed_at_deadline = orch.get_settings().enabled;
        assert!(displayed_at_deadline);

        // Release the blocked refresh; it fails and rolls back.
        tx.send(()).unwrap();
        let late_reply_success = update_handle.await.unwrap();
        assert!(!late_reply_success);
        assert_eq!(orch.get_settings(), previous);
        assert!(!orch.get_settings().enabled);
    }

    // === Additional session_retired and stale-rollback guard tests ===

    #[tokio::test]
    async fn session_retired_on_refresh_skips_rollback() {
        let resolver = Arc::new(RunningResolver::new(
            SessionBlocklistUpdateResult::SessionRetired,
        ));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            disabled_settings(&blocklists_dir),
        );
        let next = enabled_level(&dir_path, "multi");
        assert!(!orch.update_settings(next.clone(), true).await);
        // Session retired does not roll back the already-committed state.
        assert_eq!(store.settings(), next);
    }

    #[test]
    fn stale_rollback_is_skipped_when_settings_changed_after_failure() {
        let env = TestEnv::new();
        let initial = disabled_settings(&env.blocklists_dir);
        let failed = enabled_level(&env.blocklists_dir, "multi");
        let newer = enabled_level(&env.blocklists_dir, "pro");
        env.seed(&newer);

        assert!(!env.orch.rollback(&failed, &initial, Some(1)));
        assert_eq!(env.store.settings(), newer);
    }

    #[test]
    fn session_admission_checker_rejects_retired_session_on_mutate() {
        let dir = TempDir::new().unwrap();
        let admitted = Arc::new(AtomicBool::new(false));
        let a = Arc::clone(&admitted);
        let store = StateFileBlocklistSettingsStore::new(
            dir.path().join("state.json"),
            dir.path().join("blocklist_settings.json"),
            dir.path().join("blocklists").to_string_lossy().into_owned(),
            Arc::new(SystemAgentClock),
        )
        .with_session_admission_checker(Arc::new(move |_| a.load(Ordering::SeqCst)));

        let res = store.mutate(Some(1), LastUpdatedPolicy::PreservePersisted, &|_| {
            Some(disabled_settings("/tmp"))
        });
        assert_eq!(res, BlocklistSettingsMutation::SessionRetired);
    }

    #[tokio::test]
    async fn update_settings_with_required_session_zero_rejects_serving_resolver_without_download()
    {
        let resolver = Arc::new(RunningResolver::new(SessionBlocklistUpdateResult::Changed));
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            disabled_settings(&blocklists_dir),
        );
        let next = enabled_level(&dir_path, "multi");
        assert!(
            !orch
                .update_settings_for_session(next, true, Some(0), false)
                .await
        );
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 0);
        assert!(!store.settings().enabled);
    }

    #[test]
    fn state_file_settings_read_waits_for_state_file_lock() {
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();

        let store = Arc::new(StateFileBlocklistSettingsStore::new(
            state_file.clone(),
            projection_file,
            blocklists_dir.clone(),
            Arc::new(SystemAgentClock),
        ));
        store.bootstrap_settings();
        let disabled = disabled_settings(&blocklists_dir);
        let seeded = store.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| {
            Some(disabled.clone())
        });
        assert!(matches!(seeded, BlocklistSettingsMutation::Replaced(_)));
        assert!(!store.settings().enabled);

        let writer_ready = Arc::new(std::sync::Barrier::new(2));
        let writer_ready_clone = Arc::clone(&writer_ready);
        let state_file_clone = state_file.clone();
        let store_clone = Arc::clone(&store);
        let blocklists_dir_clone = blocklists_dir.clone();

        let writer = std::thread::spawn(move || {
            let _guard = file_lock::acquire(&state_file_clone).unwrap();
            writer_ready_clone.wait();
            std::thread::sleep(std::time::Duration::from_millis(80));
            let enabled = enabled_level(&blocklists_dir_clone, "multi");
            let outcome = store_clone.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| {
                Some(enabled.clone())
            });
            assert!(matches!(outcome, BlocklistSettingsMutation::Replaced(_)));
        });

        writer_ready.wait();
        let observed = store.settings();
        writer.join().unwrap();
        assert!(
            observed.enabled,
            "settings() must wait for state.json.lock and observe the committed write"
        );
    }

    #[tokio::test]
    async fn queued_enable_behind_closed_gate_never_overwrites_newer_disable() {
        let resolver = Arc::new(RunningResolver::new(SessionBlocklistUpdateResult::Changed));
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let store = Arc::new(StateFileBlocklistSettingsStore::new(
            state_file,
            projection_file,
            blocklists_dir.clone(),
            Arc::new(SystemAgentClock),
        ));
        store.bootstrap_settings();
        let disabled = disabled_settings(&blocklists_dir);
        assert!(matches!(
            store.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| Some(
                disabled.clone()
            )),
            BlocklistSettingsMutation::Replaced(_)
        ));

        let gate = NetworkReadyGate::new();
        let orch = Arc::new(BlocklistOrchestrator::new(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            Arc::clone(&store) as Arc<dyn BlocklistSettingsStore>,
            blocklists_dir.clone(),
            gate.clone(),
        ));

        let enabled = enabled_level(&blocklists_dir, "multi");
        let staged = orch.stage_settings_update(enabled.clone(), true, Some(1));
        let StagedBlocklistUpdate::NeedsRefresh {
            previous_settings,
            session_generation,
            is_first_enable,
        } = staged
        else {
            panic!("expected NeedsRefresh, got {staged:?}");
        };
        assert!(store.settings().enabled);

        let orch_for_enable = Arc::clone(&orch);
        let enable_task = tokio::spawn(async move {
            orch_for_enable
                .finish_staged_refresh(
                    enabled,
                    previous_settings,
                    session_generation,
                    true,
                    is_first_enable,
                )
                .await
        });

        tokio::task::yield_now().await;

        // While Enable is parked on the closed gate, Disable arrives and commits immediately.
        assert_eq!(
            orch.stage_settings_update(disabled.clone(), true, Some(1)),
            StagedBlocklistUpdate::Completed
        );
        assert!(!store.settings().enabled);

        // Opening the gate wakes Enable, which must observe Disable and skip without overwriting.
        assert!(gate.mark_ready("test", None));
        let enable_result = enable_task.await.unwrap();
        assert!(!enable_result);
        assert!(!store.settings().enabled);
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 0);
    }

    // === 9 cases ported from AgentConfigurationSafetyTests / Fatia30 / Fatia0 ===

    struct ConfigurableBlocklistResolver {
        running: AtomicBool,
        lifecycle: Mutex<ResolverLifecycleState>,
        session_gen: std::sync::atomic::AtomicU64,
        configure_calls: AtomicUsize,
        configure_result: Mutex<SessionBlocklistApplyResult>,
        on_first_configure: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        reload_result: Mutex<SessionBlocklistApplyResult>,
        on_reload: Mutex<Option<Box<dyn FnOnce() + Send>>>,
        core_admits_session: AtomicBool,
    }

    impl ConfigurableBlocklistResolver {
        fn new() -> Self {
            Self {
                running: AtomicBool::new(true),
                lifecycle: Mutex::new(ResolverLifecycleState::Serving),
                session_gen: std::sync::atomic::AtomicU64::new(1),
                configure_calls: AtomicUsize::new(0),
                configure_result: Mutex::new(SessionBlocklistApplyResult::Applied),
                on_first_configure: Mutex::new(None),
                reload_result: Mutex::new(SessionBlocklistApplyResult::Applied),
                on_reload: Mutex::new(None),
                core_admits_session: AtomicBool::new(false),
            }
        }
    }

    impl BlocklistResolverBackend for ConfigurableBlocklistResolver {
        fn is_running(&self) -> bool {
            self.running.load(Ordering::SeqCst)
        }
        fn lifecycle_state(&self) -> ResolverLifecycleState {
            *self.lifecycle.lock().unwrap()
        }
        fn current_session_generation(&self) -> u64 {
            self.session_gen.load(Ordering::SeqCst)
        }
        fn configure_blocklist(
            &self,
            _state_file: &str,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            let call = self.configure_calls.fetch_add(1, Ordering::SeqCst);
            if call == 0 {
                if let Some(cb) = self.on_first_configure.lock().unwrap().take() {
                    cb();
                }
            }
            *self.configure_result.lock().unwrap()
        }
        fn reload_blocklist(
            &self,
            _state_file: Option<&str>,
            _blocklists_dir: Option<&str>,
            _expected_session: u64,
        ) -> SessionBlocklistApplyResult {
            if let Some(cb) = self.on_reload.lock().unwrap().take() {
                cb();
            }
            *self.reload_result.lock().unwrap()
        }
        fn force_blocklist_update(&self, _expected_session: u64) -> SessionBlocklistUpdateResult {
            SessionBlocklistUpdateResult::Unchanged
        }
        fn core_admission_session(&self, session: u64) -> Option<u64> {
            self.core_admits_session
                .load(Ordering::SeqCst)
                .then_some(session)
        }
    }

    #[tokio::test]
    async fn blocklist_settings_rollback_when_resolver_rejects_configuration() {
        let resolver = Arc::new(ConfigurableBlocklistResolver::new());
        *resolver.configure_result.lock().unwrap() = SessionBlocklistApplyResult::Failed;

        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            disabled_settings(&blocklists_dir),
        );
        let initial = disabled_settings(&dir_path);
        let next = ads_settings(&dir_path);

        assert!(!orch.update_settings(next, false).await);
        assert_eq!(orch.get_settings(), initial);
        assert_eq!(store.settings(), initial);
    }

    #[tokio::test]
    async fn configure_failure_rollback_does_not_overwrite_newer_settings() {
        let resolver = Arc::new(ConfigurableBlocklistResolver::new());
        *resolver.configure_result.lock().unwrap() = SessionBlocklistApplyResult::Failed;

        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            disabled_settings(&blocklists_dir),
        );
        let newer = malware_settings(&dir_path);
        let store_for_cb = Arc::clone(&store);
        let newer_for_cb = newer.clone();
        *resolver.on_first_configure.lock().unwrap() = Some(Box::new(move || {
            let outcome = store_for_cb.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| {
                Some(newer_for_cb.clone())
            });
            assert!(matches!(outcome, BlocklistSettingsMutation::Replaced(_)));
        }));

        assert!(!orch.update_settings(ads_settings(&dir_path), false).await);
        assert_eq!(orch.get_settings(), newer);
        assert_eq!(store.settings(), newer);
    }

    #[tokio::test]
    async fn reload_failure_rolls_back_blocklist_settings() {
        let resolver = Arc::new(ConfigurableBlocklistResolver::new());
        *resolver.reload_result.lock().unwrap() = SessionBlocklistApplyResult::Failed;

        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            ads_settings(&blocklists_dir),
        );
        let old_settings = ads_settings(&dir_path);
        let mut failed_settings = old_settings.clone();
        failed_settings.enabled = false;

        assert!(!orch.update_settings(failed_settings, true).await);
        assert_eq!(orch.get_settings(), old_settings);
        assert_eq!(store.settings(), old_settings);
    }

    #[tokio::test]
    async fn reload_failure_rollback_does_not_overwrite_newer_settings() {
        let resolver = Arc::new(ConfigurableBlocklistResolver::new());
        *resolver.reload_result.lock().unwrap() = SessionBlocklistApplyResult::Failed;

        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, store, orch, dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            ads_settings(&blocklists_dir),
        );
        let newer = malware_settings(&dir_path);
        let store_for_cb = Arc::clone(&store);
        let newer_for_cb = newer.clone();
        *resolver.on_reload.lock().unwrap() = Some(Box::new(move || {
            let outcome = store_for_cb.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| {
                Some(newer_for_cb.clone())
            });
            assert!(matches!(outcome, BlocklistSettingsMutation::Replaced(_)));
        }));
        let mut failed_settings = ads_settings(&dir_path);
        failed_settings.enabled = false;

        assert!(!orch.update_settings(failed_settings, true).await);
        assert_eq!(orch.get_settings(), newer);
        assert_eq!(store.settings(), newer);
    }

    #[tokio::test]
    async fn blocklist_settings_disk_write_failure_does_not_configure_resolver() {
        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("missing-parent").join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let resolver = Arc::new(ConfigurableBlocklistResolver::new());
        let store = Arc::new(StateFileBlocklistSettingsStore::new(
            state_file.clone(),
            projection_file.clone(),
            blocklists_dir.clone(),
            Arc::new(SystemAgentClock),
        ));
        let orch = BlocklistOrchestrator::new(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            Arc::clone(&store) as Arc<dyn BlocklistSettingsStore>,
            blocklists_dir.clone(),
            NetworkReadyGate::already_ready(),
        );
        let new_settings = ads_settings(&blocklists_dir);

        assert!(!orch.update_settings(new_settings.clone(), false).await);
        assert_ne!(orch.get_settings(), new_settings);
        assert_eq!(resolver.configure_calls.load(Ordering::SeqCst), 0);
        assert!(!state_file.exists());
        assert!(!projection_file.exists());
    }

    #[test]
    fn blocklist_rollback_ignores_last_updated_when_configuration_still_matches() {
        let env = TestEnv::new();
        let mut refreshed = ads_settings(&env.blocklists_dir);
        refreshed.last_updated = Some(unix_to_cf(1_234.0));
        // Seed with Replace so `last_updated` is written to disk.
        let outcome = env.store.mutate(None, LastUpdatedPolicy::Replace, &|_| {
            Some(refreshed.clone())
        });
        assert!(matches!(outcome, BlocklistSettingsMutation::Replaced(_)));
        assert_eq!(env.persisted().last_updated, Some(unix_to_cf(1_234.0)));

        let failed_settings = ads_settings(&env.blocklists_dir);
        let old_settings = disabled_settings(&env.blocklists_dir);
        assert!(env.orch.rollback(&failed_settings, &old_settings, None));
        assert_eq!(env.orch.get_settings(), old_settings);
        assert_eq!(env.persisted(), old_settings);
    }

    #[tokio::test]
    async fn force_blocklist_update_returns_false_while_resolver_stopped() {
        let resolver = Arc::new(StoppedResolver::new());
        let dir = TempDir::new().unwrap();
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let (_d, _store, orch, _dir_path) = make_stopped_env(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            ads_settings(&blocklists_dir),
        );

        assert!(!orch.force_update().await);
        assert_eq!(resolver.refreshes.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn blocklist_edit_while_draining_is_rejected_without_waiting_on_state_lock() {
        let resolver = Arc::new(ConfigurableBlocklistResolver::new());
        *resolver.lifecycle.lock().unwrap() = ResolverLifecycleState::Draining;
        resolver.running.store(false, Ordering::SeqCst);

        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();
        let store = Arc::new(StateFileBlocklistSettingsStore::new(
            state_file.clone(),
            projection_file,
            blocklists_dir.clone(),
            Arc::new(SystemAgentClock),
        ));
        let baseline = ads_settings(&blocklists_dir);
        assert!(matches!(
            store.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| Some(
                baseline.clone()
            )),
            BlocklistSettingsMutation::Replaced(_)
        ));
        let orch = Arc::new(BlocklistOrchestrator::new(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            Arc::clone(&store) as Arc<dyn BlocklistSettingsStore>,
            blocklists_dir.clone(),
            NetworkReadyGate::already_ready(),
        ));
        let mut edited = baseline.clone();
        edited.set_level(CategoryLevel::Ultimate, BlocklistCategory::AdsTracking);

        // Hold `state.json.lock` exclusively on this thread while spawning the edit.
        let lock_guard = file_lock::acquire(&state_file).expect("acquire state.json.lock");
        let (tx, rx) = std::sync::mpsc::channel();
        let orch_bg = Arc::clone(&orch);
        let handle = std::thread::spawn(move || {
            let outcome = orch_bg.stage_settings_update(edited, true, None);
            tx.send(outcome).unwrap();
        });

        let outcome = rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .expect("draining edit must reject immediately without waiting on state.json.lock");
        assert_eq!(outcome, StagedBlocklistUpdate::Rejected);
        handle.join().unwrap();
        drop(lock_guard);

        assert_eq!(store.settings(), baseline);
    }

    #[test]
    fn blocklist_edit_and_rollback_waiting_on_state_lock_across_backend_restart_are_rejected() {
        struct MutationEntrySignalingStore {
            base: Arc<StateFileBlocklistSettingsStore>,
            entered_tx: Mutex<Option<std::sync::mpsc::Sender<()>>>,
        }

        impl BlocklistSettingsStore for MutationEntrySignalingStore {
            fn state_file_path(&self) -> &str {
                self.base.state_file_path()
            }
            fn settings(&self) -> BlocklistSettings {
                self.base.settings()
            }
            fn bootstrap_settings(&self) -> bool {
                self.base.bootstrap_settings()
            }
            fn mutate(
                &self,
                expected_session: Option<u64>,
                last_updated_policy: LastUpdatedPolicy,
                transform: &dyn Fn(&BlocklistSettings) -> Option<BlocklistSettings>,
            ) -> BlocklistSettingsMutation {
                if expected_session.is_some() {
                    if let Some(tx) = self.entered_tx.lock().unwrap().take() {
                        let _ = tx.send(());
                    }
                }
                self.base
                    .mutate(expected_session, last_updated_policy, transform)
            }
        }

        let dir = TempDir::new().unwrap();
        let state_file = dir.path().join("state.json");
        let projection_file = dir.path().join("blocklist_settings.json");
        let blocklists_dir = dir.path().join("blocklists").to_string_lossy().into_owned();

        let resolver = Arc::new(ConfigurableBlocklistResolver::new());
        resolver.core_admits_session.store(true, Ordering::SeqCst);
        let resolver_for_checker = Arc::clone(&resolver);

        let base_store = Arc::new(
            StateFileBlocklistSettingsStore::new(
                state_file.clone(),
                projection_file,
                blocklists_dir.clone(),
                Arc::new(SystemAgentClock),
            )
            .with_session_admission_checker(Arc::new(move |expected| {
                resolver_for_checker.lifecycle_state() == ResolverLifecycleState::Serving
                    && resolver_for_checker.current_session_generation() == expected
            })),
        );

        let baseline = ads_settings(&blocklists_dir);
        assert!(matches!(
            base_store.mutate(None, LastUpdatedPolicy::PreservePersisted, &|_| Some(
                baseline.clone()
            )),
            BlocklistSettingsMutation::Replaced(_)
        ));

        let signaling_store = Arc::new(MutationEntrySignalingStore {
            base: Arc::clone(&base_store),
            entered_tx: Mutex::new(None),
        });
        let orch = Arc::new(BlocklistOrchestrator::new(
            Arc::clone(&resolver) as Arc<dyn BlocklistResolverBackend>,
            Arc::clone(&signaling_store) as Arc<dyn BlocklistSettingsStore>,
            blocklists_dir.clone(),
            NetworkReadyGate::already_ready(),
        ));
        let mut disabled = baseline.clone();
        disabled.enabled = false;

        // 1. Edit admitted against session G=1 must not commit after restart to G+1=2.
        {
            let (tx, rx) = std::sync::mpsc::channel();
            *signaling_store.entered_tx.lock().unwrap() = Some(tx);

            let lock_guard = file_lock::acquire(&state_file).expect("hold state.json.lock");
            let orch_bg = Arc::clone(&orch);
            let disabled_bg = disabled.clone();
            let handle =
                std::thread::spawn(move || orch_bg.stage_settings_update(disabled_bg, true, None));

            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("update must reach state-file transaction");
            // Simulate backend restart G (1) -> G+1 (2) while holding state.json.lock.
            resolver.session_gen.store(2, Ordering::SeqCst);
            drop(lock_guard);

            let outcome = handle.join().unwrap();
            assert_eq!(
                outcome,
                StagedBlocklistUpdate::Rejected,
                "an edit admitted against G must not commit in G+1"
            );
            assert_eq!(base_store.settings(), baseline);
            assert_eq!(resolver.current_session_generation(), 2);
        }

        // 2. Rollback admitted against session G+1=2 must not commit after restart to G+2=3.
        {
            let (tx, rx) = std::sync::mpsc::channel();
            *signaling_store.entered_tx.lock().unwrap() = Some(tx);
            let current = orch.get_settings();

            let lock_guard = file_lock::acquire(&state_file).expect("hold state.json.lock");
            let orch_bg = Arc::clone(&orch);
            let disabled_bg = disabled.clone();
            let handle = std::thread::spawn(move || orch_bg.rollback(&current, &disabled_bg, None));

            rx.recv_timeout(std::time::Duration::from_secs(5))
                .expect("rollback must reach state-file transaction");
            resolver.session_gen.store(3, Ordering::SeqCst);
            drop(lock_guard);

            let rolled_back = handle.join().unwrap();
            assert!(
                !rolled_back,
                "a rollback admitted against G+1 must not commit in G+2"
            );
            assert_eq!(base_store.settings(), baseline);
            assert_eq!(resolver.current_session_generation(), 3);
        }
    }
}
