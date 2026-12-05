// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The catalog byte for byte against the values `state.json` files already
//! persist and the blocklist files already on disk use. Identifiers, list ids
//! and entry names are persisted, so none of them may change.

use super::*;

/// `(category, level, list id, display name)` for every level a category
/// offers.
const PERSISTED_LEVELS: [(&str, Level, &str, &str); 18] = [
    ("ads_tracking", Level::Light, "light", "Light"),
    ("ads_tracking", Level::Normal, "multi", "Normal"),
    ("ads_tracking", Level::Pro, "pro", "Pro"),
    ("ads_tracking", Level::ProPlus, "pro.plus", "Pro Plus"),
    ("ads_tracking", Level::Ultimate, "ultimate", "Ultimate"),
    ("malware_security", Level::Light, "fake", "Light"),
    ("malware_security", Level::Normal, "tif.mini", "Normal"),
    ("malware_security", Level::Pro, "tif.medium", "Pro"),
    ("malware_security", Level::Ultimate, "tif", "Ultimate"),
    ("adult", Level::Light, "nsfw", ""),
    ("gambling", Level::Light, "gambling.mini", "Light"),
    ("gambling", Level::Normal, "gambling.medium", "Normal"),
    ("gambling", Level::Pro, "gambling", "Pro"),
    ("social", Level::Light, "social", ""),
    ("misc", Level::Light, "popupads", "Light"),
    ("misc", Level::Normal, "urlshortener", "Normal"),
    ("misc", Level::Pro, "doh", "Pro"),
    // Not offered: no entry.
    ("malware_security", Level::ProPlus, "", ""),
];

const LEVELS: [Level; 6] = [
    Level::Disabled,
    Level::Light,
    Level::Normal,
    Level::Pro,
    Level::ProPlus,
    Level::Ultimate,
];

fn category(identifier: &str) -> Category {
    Category::from_identifier(identifier).expect("known identifier")
}

#[test]
fn categories_keep_their_identifiers_names_and_order() {
    let rows: Vec<(&str, &str)> = Category::ALL
        .iter()
        .map(|category| (category.identifier(), category.name()))
        .collect();
    assert_eq!(
        rows,
        [
            ("ads_tracking", "Ads & Tracking"),
            ("malware_security", "Malware & Security"),
            ("adult", "Adult Content"),
            ("gambling", "Gambling"),
            ("social", "Social Media"),
            ("misc", "Miscellaneous"),
        ]
    );
}

#[test]
fn identifiers_match_exactly() {
    assert_eq!(
        Category::from_identifier("adult"),
        Some(Category::AdultContent)
    );
    assert_eq!(Category::from_identifier("Adult"), None);
    assert_eq!(Category::from_identifier("ads_tracking_pro"), None);
    assert_eq!(Category::from_identifier(""), None);
}

#[test]
fn level_codes_are_stable() {
    let codes: Vec<&str> = LEVELS.iter().map(|level| level.code()).collect();
    assert_eq!(
        codes,
        ["disabled", "light", "normal", "pro", "pro_plus", "ultimate"]
    );
}

#[test]
fn each_level_persists_its_list_id_and_display_name() {
    for (identifier, level, list_id, display_name) in PERSISTED_LEVELS {
        let entry = category(identifier).entry(level);
        if list_id.is_empty() {
            assert!(entry.is_none(), "{identifier} {level:?}");
            continue;
        }
        let entry = entry.unwrap_or_else(|| panic!("{identifier} {level:?}"));
        assert_eq!(entry.list_id, list_id, "{identifier} {level:?}");
        assert_eq!(entry.display_name, display_name, "{identifier} {level:?}");
    }
    for category in Category::ALL {
        assert!(category.entry(Level::Disabled).is_none(), "{category:?}");
    }
}

/// The levels each category offers, without `disabled`, which every category
/// offers and which writes no entry.
#[test]
fn levels_per_category() {
    let offered = |identifier: &str| -> Vec<Level> {
        category(identifier)
            .levels()
            .iter()
            .map(|entry| entry.level)
            .collect()
    };
    use Level::*;
    assert_eq!(
        offered("ads_tracking"),
        [Light, Normal, Pro, ProPlus, Ultimate]
    );
    assert_eq!(offered("malware_security"), [Light, Normal, Pro, Ultimate]);
    assert_eq!(offered("adult"), [Light]);
    assert_eq!(offered("gambling"), [Light, Normal, Pro]);
    assert_eq!(offered("social"), [Light]);
    assert_eq!(offered("misc"), [Light, Normal, Pro]);
}

/// A list id another category owns, a level code and an unknown string all
/// read as disabled.
#[test]
fn a_list_id_reads_back_as_its_level_and_anything_else_as_disabled() {
    for (identifier, level, list_id, _) in PERSISTED_LEVELS {
        if list_id.is_empty() {
            continue;
        }
        assert_eq!(category(identifier).level_for_list_id(list_id), level);
    }
    let ads = Category::AdsTracking;
    assert_eq!(ads.level_for_list_id("normal"), Level::Disabled);
    assert_eq!(ads.level_for_list_id("Multi"), Level::Disabled);
    assert_eq!(ads.level_for_list_id(""), Level::Disabled);
    assert_eq!(ads.level_for_list_id("tif"), Level::Disabled);
    assert_eq!(
        Category::MalwareSecurity.level_for_list_id("pro.plus"),
        Level::Disabled
    );
    assert_eq!(
        Category::Gambling.level_for_list_id("light"),
        Level::Disabled
    );
}

/// `BlocklistSettings.setLevel(_:for:)`: the category name, then the display
/// name when it has one.
#[test]
fn entry_names_join_the_category_and_display_names() {
    assert_eq!(
        Category::AdsTracking.entry_name(Level::ProPlus).as_deref(),
        Some("Ads & Tracking Pro Plus")
    );
    assert_eq!(
        Category::AdultContent.entry_name(Level::Light).as_deref(),
        Some("Adult Content")
    );
    assert_eq!(
        Category::SocialMedia.entry_name(Level::Light).as_deref(),
        Some("Social Media")
    );
    assert_eq!(
        Category::Miscellaneous.entry_name(Level::Light).as_deref(),
        Some("Miscellaneous Light")
    );
    assert_eq!(Category::Gambling.entry_name(Level::Disabled), None);
    assert_eq!(Category::Gambling.entry_name(Level::Ultimate), None);
}

/// `BlocklistSettings()` builds these five entries, in this order.
#[test]
fn default_levels_build_the_fresh_install_profile() {
    let profile: Vec<(String, &str, &str)> = Category::ALL
        .iter()
        .filter_map(|category| {
            let entry = category.entry(category.default_level())?;
            Some((
                category.entry_name(category.default_level())?,
                category.identifier(),
                entry.list_id,
            ))
        })
        .collect();
    let profile: Vec<(&str, &str, &str)> = profile
        .iter()
        .map(|(name, identifier, list_id)| (name.as_str(), *identifier, *list_id))
        .collect();
    assert_eq!(
        profile,
        [
            ("Ads & Tracking Normal", "ads_tracking", "multi"),
            ("Malware & Security Pro", "malware_security", "tif.medium"),
            ("Adult Content", "adult", "nsfw"),
            ("Gambling Pro", "gambling", "gambling"),
            ("Miscellaneous Light", "misc", "popupads"),
        ]
    );
    assert_eq!(Category::SocialMedia.default_level(), Level::Disabled);
}

/// The files each level downloads (`hagezi_urls`) and the databases it reads
/// (`db_stems_for_selection`), which are the same files.
#[test]
fn each_level_blocks_with_the_scheduler_files() {
    let files = |identifier: &str, list_id: &str| -> Vec<&str> {
        category(identifier)
            .entry(category(identifier).level_for_list_id(list_id))
            .expect("offered level")
            .files
            .to_vec()
    };
    assert_eq!(files("ads_tracking", "light"), ["light"]);
    assert_eq!(files("ads_tracking", "multi"), ["multi"]);
    assert_eq!(files("ads_tracking", "pro"), ["pro"]);
    assert_eq!(files("ads_tracking", "pro.plus"), ["pro.plus"]);
    assert_eq!(files("ads_tracking", "ultimate"), ["ultimate"]);
    assert_eq!(files("malware_security", "fake"), ["fake"]);
    assert_eq!(files("malware_security", "tif.mini"), ["fake", "tif.mini"]);
    assert_eq!(
        files("malware_security", "tif.medium"),
        ["fake", "tif.medium"]
    );
    assert_eq!(files("malware_security", "tif"), ["fake", "tif-1", "tif-2"]);
    assert_eq!(files("adult", "nsfw"), ["nsfw"]);
    assert_eq!(files("gambling", "gambling.mini"), ["gambling.mini"]);
    assert_eq!(files("gambling", "gambling.medium"), ["gambling.medium"]);
    assert_eq!(files("gambling", "gambling"), ["gambling"]);
    assert_eq!(files("social", "social"), ["social"]);
    assert_eq!(files("misc", "popupads"), ["popupads"]);
    assert_eq!(files("misc", "urlshortener"), ["popupads", "urlshortener"]);
    assert_eq!(files("misc", "doh"), ["popupads", "urlshortener", "doh"]);
}

#[test]
fn binary_categories_are_adult_and_social() {
    let binary: Vec<&str> = Category::ALL
        .iter()
        .filter(|category| category.is_binary())
        .map(|category| category.identifier())
        .collect();
    assert_eq!(binary, ["adult", "social"]);
}
