// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The `state.json` document as the Agent writes it, and the readers of the
//! settings the Agent applies from it: lookup history and the allowlist.
//!
//! - [`normalize_full_config`] takes a document of the current schema,
//!   validates its DNS policy structurally, and merges it with field
//!   precedence candidate, then persisted, then [`defaults`]. Starting from
//!   defaults would turn every field a caller omitted into a silent reset and
//!   would drop top-level fields a newer build wrote.
//! - [`strip_blocklist`] removes the Agent-owned `blocklist` fragment.
//! - [`history_settings`] reads the four lookup-history keys of a persisted
//!   document and [`admitted_history_settings`] those of a client payload. A
//!   present value that is not allowed is rejected, never adjusted.
//! - [`allowlist`] reads `allowlist` without repairing any entry.
//!
//! Every function keeps unknown keys and the exact value of every number it
//! does not interpret (decision 6).

use crate::domain_name::{self, NameRole};
use crate::json_codec::{JsonObject, RawJsonValue, RawNumber};
use crate::policy_metadata as policy;
use crate::policy_structural::{self, Uuid};
use crate::store_revision::{self, SchemaCompatibility};
use crate::ui_validation;
use crate::whitespace::has_surrounding_foundation_whitespace;

pub const BLOCKLIST_KEY: &str = "blocklist";
pub const HISTORY_ENABLED_KEY: &str = "queryHistoryEnabled";
pub const HISTORY_RETENTION_DAYS_KEY: &str = "queryHistoryRetentionDays";
pub const HISTORY_POPULAR_COUNT_KEY: &str = "popularPrefetchCount";
pub const HISTORY_POPULAR_DAYS_KEY: &str = "popularPrefetchDays";
pub const REBINDING_PROTECTION_ENABLED_KEY: &str = "rebindingProtectionEnabled";
pub const REBINDING_BLOCKED_RANGES_KEY: &str = "rebindingBlockedRanges";
pub const REBINDING_ALLOWED_DOMAINS_KEY: &str = "rebindingAllowedDomains";
const SCHEMA_VERSION_KEY: &str = "schemaVersion";
const DOH_PROVIDERS_KEY: &str = "dohProviders";
const DOH_DISPATCH_MODE_KEY: &str = "dohDispatchMode";
const ALLOWLIST_KEY: &str = "allowlist";

/// The 21 keys every normalized document holds, with the shipped defaults.
pub fn defaults() -> JsonObject {
    let flag = |value: bool| RawJsonValue::Bool(value);
    let number = |value: u32| RawJsonValue::Number(RawNumber::from(i64::from(value)));
    let strings = |values: &[&str]| {
        RawJsonValue::Array(
            values
                .iter()
                .map(|value| RawJsonValue::String((*value).to_owned()))
                .collect(),
        )
    };
    [
        ("configRevision", number(0)),
        ("isEnabled", flag(policy::DEFAULT_IS_ENABLED)),
        ("dnssecEnabled", flag(policy::DEFAULT_DNSSEC_ENABLED)),
        (
            "logQueriesEnabled",
            flag(policy::DEFAULT_LOG_QUERIES_ENABLED),
        ),
        (
            "logRepliesEnabled",
            flag(policy::DEFAULT_LOG_REPLIES_ENABLED),
        ),
        ("prefetchEnabled", flag(policy::DEFAULT_PREFETCH_ENABLED)),
        (
            "serveExpiredEnabled",
            flag(policy::DEFAULT_SERVE_EXPIRED_ENABLED),
        ),
        (
            DOH_PROVIDERS_KEY,
            strings(&policy::DOH_DEFAULT_PROVIDER_IDS),
        ),
        (
            DOH_DISPATCH_MODE_KEY,
            RawJsonValue::String(policy::DOH_DEFAULT_DISPATCH_MODE.to_owned()),
        ),
        (
            "dnsAnswerRefinementEnabled",
            flag(policy::DEFAULT_DNS_ANSWER_REFINEMENT_ENABLED),
        ),
        (HISTORY_ENABLED_KEY, flag(policy::HISTORY_DEFAULT_ENABLED)),
        (
            HISTORY_RETENTION_DAYS_KEY,
            number(policy::HISTORY_DEFAULT_RETENTION_DAYS),
        ),
        (
            HISTORY_POPULAR_COUNT_KEY,
            number(policy::HISTORY_DEFAULT_POPULAR_COUNT),
        ),
        (
            HISTORY_POPULAR_DAYS_KEY,
            number(policy::HISTORY_DEFAULT_POPULAR_DAYS),
        ),
        (
            "blockDohDotEnabled",
            flag(policy::DEFAULT_BLOCK_DOH_DOT_ENABLED),
        ),
        (
            REBINDING_PROTECTION_ENABLED_KEY,
            flag(policy::REBINDING_DEFAULT_ENABLED),
        ),
        (
            REBINDING_BLOCKED_RANGES_KEY,
            strings(&policy::REBINDING_DEFAULT_BLOCKED_RANGE_IDS),
        ),
        (
            REBINDING_ALLOWED_DOMAINS_KEY,
            RawJsonValue::Array(Vec::new()),
        ),
        ("customZones", RawJsonValue::Array(Vec::new())),
        ("dnsOverrides", RawJsonValue::Array(Vec::new())),
        (ALLOWLIST_KEY, RawJsonValue::Array(Vec::new())),
    ]
    .into_iter()
    .map(|(key, value)| (key.to_owned(), value))
    .collect()
}

/// Why a document cannot be normalized. The text is for logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection(pub String);

/// `candidate` normalized and merged over `persisted` and [`defaults`].
///
/// Rejected: a `schemaVersion` other than absent or 1 (this build must not
/// rewrite it), a structurally invalid DNS policy, or a setting holding a
/// number `f64` cannot hold (Foundation refused such a file whole).
///
/// `configRevision` is the candidate's exact integer revision, 0 when it has
/// none. `dohProviders` keeps the known ids in canonical order, falling back
/// to the defaults. An unknown `dohDispatchMode` becomes the default.
/// `schemaVersion` is removed: like `timestamp` it describes the file, not the
/// configuration, and the writer stamps it.
pub fn normalize_full_config(
    candidate: &JsonObject,
    persisted: Option<&JsonObject>,
) -> Result<JsonObject, Rejection> {
    if store_revision::schema_compatibility(candidate) != SchemaCompatibility::Current {
        return Err(Rejection(
            "schema version this build does not write".to_owned(),
        ));
    }
    let (_, validated) = policy_structural::normalized_document(candidate)
        .map_err(|rejection| Rejection(rejection.reason().to_owned()))?;
    let RawJsonValue::Object(validated) = validated else {
        return Err(Rejection("document is not an object".to_owned()));
    };
    if let Some(key) = known_key_beyond_f64(&validated) {
        return Err(Rejection(format!("{key} holds a number beyond f64")));
    }

    let revision = store_revision::revision(&validated);
    let empty = JsonObject::default();
    let mut merged: JsonObject = validated
        .iter()
        .chain(persisted.unwrap_or(&empty).iter())
        .map(|(key, value)| (key.to_owned(), value.clone()))
        .chain(defaults().iter().map(|(k, v)| (k.to_owned(), v.clone())))
        .collect();

    merged.set(
        "configRevision",
        RawJsonValue::Number(RawNumber::from(revision)),
    );
    let providers = match merged.get(DOH_PROVIDERS_KEY) {
        Some(RawJsonValue::Array(items)) => items
            .iter()
            .map(RawJsonValue::as_str)
            .collect::<Option<Vec<&str>>>()
            .map(|ids| policy::canonicalize_doh_providers(&ids)),
        _ => None,
    }
    .unwrap_or_else(|| policy::DOH_DEFAULT_PROVIDER_IDS.to_vec());
    merged.set(
        DOH_PROVIDERS_KEY,
        RawJsonValue::Array(
            providers
                .into_iter()
                .map(|id| RawJsonValue::String(id.to_owned()))
                .collect(),
        ),
    );
    let mode_is_known = merged
        .get(DOH_DISPATCH_MODE_KEY)
        .and_then(RawJsonValue::as_str)
        .is_some_and(|mode| policy::DOH_DISPATCH_MODE_IDS.contains(&mode));
    if !mode_is_known {
        merged.set(
            DOH_DISPATCH_MODE_KEY,
            RawJsonValue::String(policy::DOH_DEFAULT_DISPATCH_MODE.to_owned()),
        );
    }
    let rebinding = crate::rebinding::parse_settings(&merged);
    merged.set(
        REBINDING_PROTECTION_ENABLED_KEY,
        RawJsonValue::Bool(rebinding.enabled),
    );
    merged.set(
        REBINDING_BLOCKED_RANGES_KEY,
        RawJsonValue::Array(
            rebinding
                .blocked_ranges
                .into_iter()
                .map(|id| RawJsonValue::String(id.to_owned()))
                .collect(),
        ),
    );
    if !matches!(
        rebinding_allowed_domains(&merged),
        Allowlist::Valid(ref entries)
            if entries
                .iter()
                .all(|entry| crate::rebinding::RebindingDomainRule::parse(&entry.domain).is_some())
    ) {
        merged.set(
            REBINDING_ALLOWED_DOMAINS_KEY,
            RawJsonValue::Array(Vec::new()),
        );
    }
    merged.remove(SCHEMA_VERSION_KEY);
    Ok(merged)
}

/// The first of the 20 settings of [`defaults`] whose value holds, at any
/// depth, a number `f64` cannot hold (`1e310`). Unknown keys and `timestamp`
/// may hold such numbers: they are kept, never read as settings.
/// `configRevision` is not a setting: like `revision_extract`, every reader
/// takes a value outside `0..=i64::MAX` as revision 0 (plan 1.1), so it
/// never invalidates or quarantines a file.
pub fn known_key_beyond_f64(document: &JsonObject) -> Option<&'static str> {
    const KNOWN: [&str; 20] = [
        "isEnabled",
        "dnssecEnabled",
        "logQueriesEnabled",
        "logRepliesEnabled",
        "prefetchEnabled",
        "serveExpiredEnabled",
        DOH_PROVIDERS_KEY,
        DOH_DISPATCH_MODE_KEY,
        "dnsAnswerRefinementEnabled",
        HISTORY_ENABLED_KEY,
        HISTORY_RETENTION_DAYS_KEY,
        HISTORY_POPULAR_COUNT_KEY,
        HISTORY_POPULAR_DAYS_KEY,
        "blockDohDotEnabled",
        REBINDING_PROTECTION_ENABLED_KEY,
        REBINDING_BLOCKED_RANGES_KEY,
        REBINDING_ALLOWED_DOMAINS_KEY,
        "customZones",
        "dnsOverrides",
        ALLOWLIST_KEY,
    ];
    KNOWN
        .into_iter()
        .find(|key| document.get(key).is_some_and(holds_number_beyond_f64))
}

/// Whether `document`'s `blocklist` entry holds a number `f64` cannot hold.
///
/// `foundation_view` leaves `blocklist` intact even beyond `f64` so a document
/// with an unreadable blocklist timestamp is refused rather than treated as
/// missing and overwritten with defaults.
pub fn blocklist_holds_number_beyond_f64(document: &JsonObject) -> bool {
    document
        .get(BLOCKLIST_KEY)
        .is_some_and(holds_number_beyond_f64)
}

/// Whether `value` holds, at any depth, a number `f64` cannot hold.
pub(crate) fn holds_number_beyond_f64(value: &RawJsonValue) -> bool {
    let mut pending = vec![value];
    while let Some(node) = pending.pop() {
        match node {
            RawJsonValue::Number(number) => {
                // Rounding and underflow are fine: Foundation reads
                // `2.0000000000000001` and `1e-400`. It refuses infinity.
                if !number.as_str().parse::<f64>().is_ok_and(f64::is_finite) {
                    return true;
                }
            }
            RawJsonValue::Array(items) => pending.extend(items),
            RawJsonValue::Object(object) => pending.extend(object.iter().map(|(_, v)| v)),
            RawJsonValue::Null | RawJsonValue::Bool(_) | RawJsonValue::String(_) => {}
        }
    }
    false
}

/// `document` without its `blocklist` member, whatever that member holds.
/// The Agent owns the fragment, so a client never sends or compares it.
pub fn strip_blocklist(document: &JsonObject) -> JsonObject {
    let mut stripped = document.clone();
    stripped.remove(BLOCKLIST_KEY);
    stripped
}

/// The lookup-history settings of a `state.json` document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistorySettings {
    pub enabled: bool,
    pub retention_days: i64,
    pub popular_count: i64,
    pub popular_days: i64,
}

/// Why the history keys are refused. `Display` is the user-visible text the
/// App and the Agent log and show, frozen in
/// `Tests/Fixtures/config-abi/store-validate_history_settings.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HistoryError {
    WrongType { key: &'static str },
    RetentionDays(i64),
    PopularCount(i64),
    PopularDays(i64),
    PopularDaysExceedRetention { days: i64, retention_days: i64 },
}

impl std::fmt::Display for HistoryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn not_a_choice(
            f: &mut std::fmt::Formatter<'_>,
            key: &str,
            value: i64,
            choices: &[u32],
        ) -> std::fmt::Result {
            let choices: Vec<String> = choices.iter().map(u32::to_string).collect();
            write!(f, "{key} {value} is not one of {}", choices.join(", "))
        }
        match self {
            Self::WrongType { key } => write!(f, "{key} has the wrong type"),
            Self::RetentionDays(value) => not_a_choice(
                f,
                HISTORY_RETENTION_DAYS_KEY,
                *value,
                &policy::HISTORY_RETENTION_DAY_CHOICES,
            ),
            Self::PopularCount(value) => not_a_choice(
                f,
                HISTORY_POPULAR_COUNT_KEY,
                *value,
                &policy::HISTORY_POPULAR_COUNT_CHOICES,
            ),
            Self::PopularDays(value) => not_a_choice(
                f,
                HISTORY_POPULAR_DAYS_KEY,
                *value,
                &policy::HISTORY_POPULAR_DAY_CHOICES,
            ),
            Self::PopularDaysExceedRetention {
                days,
                retention_days,
            } => write!(
                f,
                "{HISTORY_POPULAR_DAYS_KEY} {days} is longer than {HISTORY_RETENTION_DAYS_KEY} {retention_days}"
            ),
        }
    }
}

/// How the history integers of a document must be written.
#[derive(Clone, Copy)]
enum IntegerSpelling {
    /// A persisted or merged document: a number counts by its exact value,
    /// so `30.0` on disk is 30, as the Agent reads it at launch. Refusing it
    /// would block every later save, even one that never touches history.
    ExactValue,
    /// A payload a client sends: `30.0` and `3e1` are the wrong type, the
    /// verdict `CFNumberIsFloatType` gives at the XPC boundary.
    Integer,
}

/// Reads the four history keys of a persisted or merged document. A missing
/// key takes its default. Types are checked first, in key order, then the
/// allowed choices. A number is an integer when its exact value is one.
pub fn history_settings(document: &JsonObject) -> Result<HistorySettings, HistoryError> {
    read_history(document, IntegerSpelling::ExactValue)
}

/// [`history_settings`] for a payload a client sends, the
/// `validate_history_settings` op: an integer written with a fraction or an
/// exponent is the wrong type.
pub fn admitted_history_settings(document: &JsonObject) -> Result<HistorySettings, HistoryError> {
    read_history(document, IntegerSpelling::Integer)
}

/// The first history integer key of a client payload whose number is written
/// with a fraction or an exponent (`30.0`, `3e1`), the wrong type at the XPC
/// boundary. `prepare_full_config_save` refuses such a payload whatever the
/// value, before merging it with the persisted document.
pub fn history_integer_written_as_float(document: &JsonObject) -> Option<&'static str> {
    [
        HISTORY_RETENTION_DAYS_KEY,
        HISTORY_POPULAR_COUNT_KEY,
        HISTORY_POPULAR_DAYS_KEY,
    ]
    .into_iter()
    .find(|key| matches!(document.get(key), Some(RawJsonValue::Number(number)) if written_as_float(number)))
}

fn written_as_float(number: &RawNumber) -> bool {
    number.as_str().contains(['.', 'e', 'E'])
}

fn read_history(
    document: &JsonObject,
    spelling: IntegerSpelling,
) -> Result<HistorySettings, HistoryError> {
    let enabled = match document.get(HISTORY_ENABLED_KEY) {
        None => policy::HISTORY_DEFAULT_ENABLED,
        Some(RawJsonValue::Bool(value)) => *value,
        Some(_) => {
            return Err(HistoryError::WrongType {
                key: HISTORY_ENABLED_KEY,
            })
        }
    };
    let retention_days = history_integer(
        document,
        HISTORY_RETENTION_DAYS_KEY,
        policy::HISTORY_DEFAULT_RETENTION_DAYS,
        spelling,
    )?;
    let popular_count = history_integer(
        document,
        HISTORY_POPULAR_COUNT_KEY,
        policy::HISTORY_DEFAULT_POPULAR_COUNT,
        spelling,
    )?;
    let popular_days = history_integer(
        document,
        HISTORY_POPULAR_DAYS_KEY,
        policy::HISTORY_DEFAULT_POPULAR_DAYS,
        spelling,
    )?;

    let allowed = |choices: &[u32], value: i64| choices.iter().any(|c| i64::from(*c) == value);
    if !allowed(&policy::HISTORY_RETENTION_DAY_CHOICES, retention_days) {
        return Err(HistoryError::RetentionDays(retention_days));
    }
    if !allowed(&policy::HISTORY_POPULAR_COUNT_CHOICES, popular_count) {
        return Err(HistoryError::PopularCount(popular_count));
    }
    if !allowed(&policy::HISTORY_POPULAR_DAY_CHOICES, popular_days) {
        return Err(HistoryError::PopularDays(popular_days));
    }
    if popular_days > retention_days {
        return Err(HistoryError::PopularDaysExceedRetention {
            days: popular_days,
            retention_days,
        });
    }
    Ok(HistorySettings {
        enabled,
        retention_days,
        popular_count,
        popular_days,
    })
}

fn history_integer(
    document: &JsonObject,
    key: &'static str,
    default: u32,
    spelling: IntegerSpelling,
) -> Result<i64, HistoryError> {
    match (document.get(key), spelling) {
        (None, _) => Ok(i64::from(default)),
        (Some(RawJsonValue::Number(number)), IntegerSpelling::Integer)
            if written_as_float(number) =>
        {
            Err(HistoryError::WrongType { key })
        }
        (Some(RawJsonValue::Number(number)), _) => {
            number.to_exact_i64().ok_or(HistoryError::WrongType { key })
        }
        (Some(_), _) => Err(HistoryError::WrongType { key }),
    }
}

/// Lenient reader of the four lookup-history keys for display, matching
/// `QueryHistorySettings.persisted(in:)`. A missing or mistyped key falls back
/// to its default; booleans are never accepted as integers and integers are
/// never accepted as booleans; stored valid integers are returned as-is.
pub fn parse_history_settings(document: &JsonObject) -> HistorySettings {
    let enabled = match document.get(HISTORY_ENABLED_KEY) {
        Some(RawJsonValue::Bool(value)) => *value,
        _ => policy::HISTORY_DEFAULT_ENABLED,
    };
    let read_int = |key: &str, default: u32| -> i64 {
        match document.get(key) {
            Some(RawJsonValue::Number(number)) => {
                number.to_exact_i64().unwrap_or_else(|| i64::from(default))
            }
            _ => i64::from(default),
        }
    };
    HistorySettings {
        enabled,
        retention_days: read_int(
            HISTORY_RETENTION_DAYS_KEY,
            policy::HISTORY_DEFAULT_RETENTION_DAYS,
        ),
        popular_count: read_int(
            HISTORY_POPULAR_COUNT_KEY,
            policy::HISTORY_DEFAULT_POPULAR_COUNT,
        ),
        popular_days: read_int(
            HISTORY_POPULAR_DAYS_KEY,
            policy::HISTORY_DEFAULT_POPULAR_DAYS,
        ),
    }
}

/// Result of updating `retention_days` on [`HistorySettings`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRetentionUpdate {
    pub settings: HistorySettings,
    pub popular_day_choices: Vec<i64>,
}

/// Applies `new_retention_days` to `settings`. `popular_day_choices` is
/// [`policy::HISTORY_POPULAR_DAY_CHOICES`] filtered to `<= new_retention_days`.
/// When `popular_days` exceeds `new_retention_days`, it is clamped to the last
/// element of `popular_day_choices` (if any, otherwise kept unchanged).
pub fn set_history_retention(
    settings: HistorySettings,
    new_retention_days: i64,
) -> HistoryRetentionUpdate {
    let popular_day_choices: Vec<i64> = policy::HISTORY_POPULAR_DAY_CHOICES
        .into_iter()
        .map(i64::from)
        .filter(|&days| days <= new_retention_days)
        .collect();
    let popular_days = if settings.popular_days > new_retention_days {
        popular_day_choices
            .last()
            .copied()
            .unwrap_or(settings.popular_days)
    } else {
        settings.popular_days
    };
    HistoryRetentionUpdate {
        settings: HistorySettings {
            enabled: settings.enabled,
            retention_days: new_retention_days,
            popular_count: settings.popular_count,
            popular_days,
        },
        popular_day_choices,
    }
}

/// One allowlist entry, `id` in canonical uppercase form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowedDomain {
    pub id: Uuid,
    pub domain: String,
    pub enabled: bool,
}

/// How `allowlist` reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allowlist {
    /// No `allowlist` key: a document from before the allowlist lived in
    /// `state.json`, distinct from an explicit empty list.
    Missing,
    Valid(Vec<AllowedDomain>),
    /// Not an array, or one entry is malformed. The Agent must not apply it,
    /// because applying a partial list would drop the user's entries.
    Invalid,
}

/// Reads `allowlist`. Each entry needs an `id` Foundation's
/// `UUID(uuidString:)` accepts, a non-empty `domain` without surrounding
/// whitespace, and `enabled` as a JSON boolean (decision 5(c): `0` and `1`
/// are rejected, as in `customZones` and `dnsOverrides`).
pub fn allowlist(document: &JsonObject) -> Allowlist {
    domain_exception_list(document, ALLOWLIST_KEY)
}

/// Reads `rebindingAllowedDomains` with the same entry grammar as [`allowlist`].
pub fn rebinding_allowed_domains(document: &JsonObject) -> Allowlist {
    domain_exception_list(document, REBINDING_ALLOWED_DOMAINS_KEY)
}

fn domain_exception_list(document: &JsonObject, key: &str) -> Allowlist {
    let Some(value) = document.get(key) else {
        return Allowlist::Missing;
    };
    let RawJsonValue::Array(items) = value else {
        return Allowlist::Invalid;
    };
    items
        .iter()
        .map(allowed_domain)
        .collect::<Option<Vec<_>>>()
        .map_or(Allowlist::Invalid, Allowlist::Valid)
}

fn allowed_domain(entry: &RawJsonValue) -> Option<AllowedDomain> {
    let RawJsonValue::Object(fields) = entry else {
        return None;
    };
    let id = Uuid::parse_persisted(fields.get("id")?.as_str()?)?;
    let domain = fields.get("domain")?.as_str()?;
    if domain.is_empty() || has_surrounding_foundation_whitespace(domain) {
        return None;
    }
    let RawJsonValue::Bool(enabled) = fields.get("enabled")? else {
        return None;
    };
    Some(AllowedDomain {
        id,
        domain: domain.to_owned(),
        enabled: *enabled,
    })
}

/// Status of a domain against allowlist entries, matching LMDB `AllowlistDb`
/// canonicalization and parent-domain coverage semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllowlistDomainStatus {
    pub valid: bool,
    pub is_covered: bool,
    pub matching_entry_index: Option<usize>,
}

/// Validates and canonicalizes an allowlist domain to the lowercase ASCII key
/// LMDB `AllowlistDb` stores: validates with `ui_validation::validate_domain(..., false)`,
/// strips a leading `*.` and trailing root dot, and applies UTS-46 strict IDNA
/// for non-ASCII names (matching `macdns-resolver`'s `DomainName::normalize`).
pub fn canonicalize_allowlist_domain(raw: &str) -> Option<String> {
    if ui_validation::validate_domain(raw, false).is_err() {
        return None;
    }
    let canonical = if raw.starts_with("*.") {
        let full = domain_name::canonicalize(raw, NameRole::OverrideOwner).ok()?;
        full.strip_prefix("*.")?.to_owned()
    } else {
        domain_name::canonicalize(raw, NameRole::ForwardZone).ok()?
    };
    (!canonical.is_empty()).then_some(canonical)
}

/// Evaluates `domain` against allowlist `entries` (`(domain, enabled)`).
///
/// - Invalid `domain` returns `{ valid: false, is_covered: false, matching_entry_index: None }`.
/// - `matching_entry_index` is the first entry (enabled or disabled) with the
///   same canonical allowlist domain as `domain`.
/// - `is_covered` is true when any enabled entry has the same canonical domain
///   or is a multi-label parent domain of `domain` (bare single-label entries
///   only match exact names, matching `AllowlistDb::check_with_parents`).
pub fn allowlist_domain_status(domain: &str, entries: &[(String, bool)]) -> AllowlistDomainStatus {
    let Some(query_canonical) = canonicalize_allowlist_domain(domain) else {
        return AllowlistDomainStatus {
            valid: false,
            is_covered: false,
            matching_entry_index: None,
        };
    };

    let mut is_covered = false;
    let mut matching_entry_index = None;

    for (index, (entry_domain, enabled)) in entries.iter().enumerate() {
        let Some(entry_canonical) = canonicalize_allowlist_domain(entry_domain) else {
            continue;
        };
        let exact_match = query_canonical == entry_canonical;
        if matching_entry_index.is_none() && exact_match {
            matching_entry_index = Some(index);
        }
        if *enabled
            && (exact_match
                || (entry_canonical.contains('.')
                    && has_label_suffix(&query_canonical, &entry_canonical)))
        {
            is_covered = true;
        }
    }

    AllowlistDomainStatus {
        valid: true,
        is_covered,
        matching_entry_index,
    }
}

fn has_label_suffix(domain: &str, base: &str) -> bool {
    domain.len() > base.len()
        && domain.ends_with(base)
        && domain.as_bytes()[domain.len() - base.len() - 1] == b'.'
}

#[cfg(test)]
mod tests;
