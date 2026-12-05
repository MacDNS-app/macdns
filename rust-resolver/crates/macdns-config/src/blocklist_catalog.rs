// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The blocklist catalog: the categories, the levels each one offers, the
//! list id each level persists and the list files it blocks with. This is the
//! only copy. The Agent, the scheduler and the fresh-install profile read it
//! here, and the App reads it through `policy_metadata`.
//!
//! A category entry in the `blocklist` fragment of `state.json` holds the
//! category `identifier`, the level's `list_id` as `level`, and
//! [`Category::entry_name`] as `name`. Every identifier and list id is
//! persisted, so none may change.

/// A blocklist category, in the order the App lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    AdsTracking,
    MalwareSecurity,
    AdultContent,
    Gambling,
    SocialMedia,
    Miscellaneous,
}

/// How much of a category is blocked. `Disabled` writes no entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Level {
    Disabled,
    Light,
    Normal,
    Pro,
    ProPlus,
    Ultimate,
}

/// One level a category offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LevelEntry {
    pub level: Level,
    /// The persisted `level` of the category entry. The scheduler's database
    /// for a list file is `{identifier}_{file}.db`.
    pub list_id: &'static str,
    /// What follows the category name in the persisted `name`. Empty for a
    /// category with a single level.
    pub display_name: &'static str,
    /// The list files (`<file>.txt` upstream) the level blocks with, in
    /// download order.
    pub files: &'static [&'static str],
}

const fn level(
    level: Level,
    list_id: &'static str,
    display_name: &'static str,
    files: &'static [&'static str],
) -> LevelEntry {
    LevelEntry {
        level,
        list_id,
        display_name,
        files,
    }
}

const ADS_TRACKING_LEVELS: &[LevelEntry] = &[
    level(Level::Light, "light", "Light", &["light"]),
    level(Level::Normal, "multi", "Normal", &["multi"]),
    level(Level::Pro, "pro", "Pro", &["pro"]),
    level(Level::ProPlus, "pro.plus", "Pro Plus", &["pro.plus"]),
    level(Level::Ultimate, "ultimate", "Ultimate", &["ultimate"]),
];
const MALWARE_SECURITY_LEVELS: &[LevelEntry] = &[
    level(Level::Light, "fake", "Light", &["fake"]),
    level(Level::Normal, "tif.mini", "Normal", &["fake", "tif.mini"]),
    level(Level::Pro, "tif.medium", "Pro", &["fake", "tif.medium"]),
    // Upstream splits the full TIF list in two files. The persisted list id
    // stays `tif`.
    level(
        Level::Ultimate,
        "tif",
        "Ultimate",
        &["fake", "tif-1", "tif-2"],
    ),
];
const ADULT_CONTENT_LEVELS: &[LevelEntry] = &[level(Level::Light, "nsfw", "", &["nsfw"])];
const GAMBLING_LEVELS: &[LevelEntry] = &[
    level(Level::Light, "gambling.mini", "Light", &["gambling.mini"]),
    level(
        Level::Normal,
        "gambling.medium",
        "Normal",
        &["gambling.medium"],
    ),
    level(Level::Pro, "gambling", "Pro", &["gambling"]),
];
const SOCIAL_MEDIA_LEVELS: &[LevelEntry] = &[level(Level::Light, "social", "", &["social"])];
const MISCELLANEOUS_LEVELS: &[LevelEntry] = &[
    level(Level::Light, "popupads", "Light", &["popupads"]),
    level(
        Level::Normal,
        "urlshortener",
        "Normal",
        &["popupads", "urlshortener"],
    ),
    level(
        Level::Pro,
        "doh",
        "Pro",
        &["popupads", "urlshortener", "doh"],
    ),
];

impl Category {
    pub const ALL: [Self; 6] = [
        Self::AdsTracking,
        Self::MalwareSecurity,
        Self::AdultContent,
        Self::Gambling,
        Self::SocialMedia,
        Self::Miscellaneous,
    ];

    /// The persisted `identifier`, also the tag lookup history records for a
    /// blocked name.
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

    /// The start of the persisted `name` of an entry.
    pub const fn name(self) -> &'static str {
        match self {
            Self::AdsTracking => "Ads & Tracking",
            Self::MalwareSecurity => "Malware & Security",
            Self::AdultContent => "Adult Content",
            Self::Gambling => "Gambling",
            Self::SocialMedia => "Social Media",
            Self::Miscellaneous => "Miscellaneous",
        }
    }

    /// The level of a fresh install.
    pub const fn default_level(self) -> Level {
        match self {
            Self::AdsTracking => Level::Normal,
            Self::MalwareSecurity => Level::Pro,
            Self::AdultContent => Level::Light,
            Self::Gambling => Level::Pro,
            Self::SocialMedia => Level::Disabled,
            Self::Miscellaneous => Level::Light,
        }
    }

    /// The levels the category offers besides `Disabled`, lightest first.
    pub const fn levels(self) -> &'static [LevelEntry] {
        match self {
            Self::AdsTracking => ADS_TRACKING_LEVELS,
            Self::MalwareSecurity => MALWARE_SECURITY_LEVELS,
            Self::AdultContent => ADULT_CONTENT_LEVELS,
            Self::Gambling => GAMBLING_LEVELS,
            Self::SocialMedia => SOCIAL_MEDIA_LEVELS,
            Self::Miscellaneous => MISCELLANEOUS_LEVELS,
        }
    }

    /// True when the category only toggles on/off (a single non-disabled level
    /// whose `display_name` is empty).
    pub const fn is_binary(self) -> bool {
        let levels = self.levels();
        levels.len() == 1 && levels[0].display_name.is_empty()
    }

    /// The category whose identifier is exactly `identifier`.
    pub fn from_identifier(identifier: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|category| category.identifier() == identifier)
    }

    /// The entry of `level`, `None` for `Disabled` and for a level the
    /// category does not offer.
    pub fn entry(self, level: Level) -> Option<&'static LevelEntry> {
        self.levels().iter().find(|entry| entry.level == level)
    }

    /// The level a persisted `level` string selects. A string this category
    /// does not persist reads as `Disabled`, as the App always read it.
    pub fn level_for_list_id(self, list_id: &str) -> Level {
        self.levels()
            .iter()
            .find(|entry| entry.list_id == list_id)
            .map_or(Level::Disabled, |entry| entry.level)
    }

    /// The persisted `name` of an entry at `level`, `None` when the level
    /// writes no entry.
    pub fn entry_name(self, level: Level) -> Option<String> {
        let entry = self.entry(level)?;
        Some(if entry.display_name.is_empty() {
            self.name().to_owned()
        } else {
            format!("{} {}", self.name(), entry.display_name)
        })
    }
}

impl Level {
    /// The code `policy_metadata` names the level by.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Light => "light",
            Self::Normal => "normal",
            Self::Pro => "pro",
            Self::ProPlus => "pro_plus",
            Self::Ultimate => "ultimate",
        }
    }
}

#[cfg(test)]
mod tests;
