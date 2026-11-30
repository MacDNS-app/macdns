// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! DNS name validation shared by the resolver and the configuration writers.
//!
//! Owners and forward-zone apexes go through [`canonicalize`], which the
//! resolver applies before publishing a policy snapshot. RDATA targets (CNAME,
//! PTR, NS, MX) go through [`validate_rdata_target`], the offline admission
//! gate. At runtime the resolver still hands targets to hickory's `Name`
//! parser, so this gate must never accept a target hickory refuses.
//!
//! Non-ASCII text follows UTS-46 as the resolver applies it: owners through
//! `idna::domain_to_ascii_strict` on the whole name, targets label by label
//! with the flags hickory's `Label::from_utf8` uses. An all-ASCII name never
//! enters IDNA processing.

use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use std::fmt;

/// TLDs reserved for local, testing and internal use. A single-label forward
/// zone or wildcard base is only accepted for one of these, so neither can
/// capture an entire public TLD. The App reads this list through the
/// `ui_reserved_tlds` op.
pub const RESERVED_TLDS: [&str; 18] = [
    "cluster",
    "corp",
    "docker",
    "example",
    "home",
    "internal",
    "intranet",
    "invalid",
    "k8s",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "onion",
    "pod",
    "private",
    "svc",
    "test",
];

/// Where a validated name is used. The role decides whether a wildcard is
/// accepted, whether a bare single label may be any host name, and which
/// label rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameRole {
    /// Override owner. Wildcards are accepted, and so is any single-label
    /// host such as `server`, because an exact single-label owner only ever
    /// answers for itself (see [`claims_subnames`]).
    OverrideOwner,
    /// Forward-zone apex. A zone routes every name under it, so a single
    /// label is limited to a reserved TLD.
    ForwardZone,
    /// Name inside RDATA (CNAME, PTR, NS, MX). Follows hickory's `Name`
    /// grammar: `_` and a leading `*` are legal, single labels are not
    /// restricted.
    RdataTarget,
}

impl NameRole {
    /// Wire spelling of the role used by the configuration ABI.
    pub const fn as_str(self) -> &'static str {
        match self {
            NameRole::OverrideOwner => "override_owner",
            NameRole::ForwardZone => "forward_zone",
            NameRole::RdataTarget => "rdata_target",
        }
    }

    /// Parses the ABI spelling. Any other text is not a role.
    pub fn from_wire(value: &str) -> Option<Self> {
        match value {
            "override_owner" => Some(NameRole::OverrideOwner),
            "forward_zone" => Some(NameRole::ForwardZone),
            "rdata_target" => Some(NameRole::RdataTarget),
            _ => None,
        }
    }
}

/// Why a name was rejected. `kind` is a stable machine-readable tag.
/// `Display` is the message the resolver reports today, [`app_reason`] the one
/// the App's writers (`DNSPolicySemanticPolicy`) report for the same verdict.
///
/// [`app_reason`]: DomainNameError::app_reason
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainNameError {
    Empty,
    ConsecutiveDots,
    WildcardNotAllowed,
    InvalidDomain,
    /// An all-ASCII label that is empty, starts or ends with `-`, or holds a
    /// character outside letters, digits and `-`. Carries the label as typed.
    InvalidAsciiLabel(String),
    /// An all-ASCII label over 63 octets.
    AsciiLabelTooLong,
    /// Carries the `idna` error text.
    InvalidIdnDomain(String),
    /// Carries the first label as typed that holds U+3002, U+FF0E or U+FF61.
    NonAsciiLabelSeparator(String),
    TooLong,
    NumericTld,
    /// A purely numeric TLD that UTS-46 produced from non-ASCII text, such as
    /// the fullwidth `１`. The App refused the typed label as one it cannot
    /// encode, so its reason differs from [`DomainNameError::NumericTld`].
    MappedNumericTld,
    /// Carries the offending single label.
    SingleLabelNotReserved(String),
    TargetEmpty,
    TargetEmptyLabel,
    /// Carries the label as typed.
    TargetLabelNotEncodable(String),
    /// Carries the label as typed.
    TargetLabelSeparator(String),
    TargetLabelTooLong,
    /// Carries the label as typed.
    TargetLabelUnsafe(String),
    TargetTooLong,
    /// A target with presentation escapes the resolver's parser refuses once
    /// they are decoded.
    TargetUnparsable,
}

impl DomainNameError {
    pub const fn kind(&self) -> &'static str {
        match self {
            DomainNameError::Empty => "empty",
            DomainNameError::ConsecutiveDots => "consecutive_dots",
            DomainNameError::WildcardNotAllowed => "wildcard_not_allowed",
            DomainNameError::InvalidDomain => "invalid_domain",
            DomainNameError::InvalidAsciiLabel(_) => "invalid_ascii_label",
            DomainNameError::AsciiLabelTooLong => "ascii_label_too_long",
            DomainNameError::InvalidIdnDomain(_) => "invalid_idn_domain",
            DomainNameError::NonAsciiLabelSeparator(_) => "non_ascii_label_separator",
            DomainNameError::TooLong => "too_long",
            DomainNameError::NumericTld | DomainNameError::MappedNumericTld => "numeric_tld",
            DomainNameError::SingleLabelNotReserved(_) => "single_label_not_reserved",
            DomainNameError::TargetEmpty => "target_empty",
            DomainNameError::TargetEmptyLabel => "target_empty_label",
            DomainNameError::TargetLabelNotEncodable(_) => "target_label_not_encodable",
            DomainNameError::TargetLabelSeparator(_) => "target_label_separator",
            DomainNameError::TargetLabelTooLong => "target_label_too_long",
            DomainNameError::TargetLabelUnsafe(_) => "target_label_unsafe",
            DomainNameError::TargetTooLong => "target_too_long",
            DomainNameError::TargetUnparsable => "target_unparsable",
        }
    }

    /// The reason `DNSPolicySemanticPolicy` gives today for the same verdict.
    /// Where the App classified a non-ASCII name differently, every IDNA
    /// rejection reads `invalid IDN domain`.
    pub fn app_reason(&self) -> String {
        match self {
            DomainNameError::InvalidAsciiLabel(label)
            | DomainNameError::NonAsciiLabelSeparator(label) => {
                format!("invalid domain label {label}")
            }
            DomainNameError::AsciiLabelTooLong
            | DomainNameError::InvalidIdnDomain(_)
            | DomainNameError::MappedNumericTld => "invalid IDN domain".to_string(),
            DomainNameError::SingleLabelNotReserved(tld) => {
                format!("single-label domain {tld} is only allowed for a reserved TLD")
            }
            other => other.to_string(),
        }
    }
}

impl fmt::Display for DomainNameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DomainNameError::Empty => f.write_str("domain is empty"),
            DomainNameError::ConsecutiveDots => f.write_str("domain has consecutive dots"),
            DomainNameError::WildcardNotAllowed => f.write_str("wildcard is not allowed"),
            DomainNameError::InvalidDomain => f.write_str("invalid domain"),
            DomainNameError::InvalidAsciiLabel(_) | DomainNameError::AsciiLabelTooLong => {
                f.write_str("invalid ASCII domain")
            }
            DomainNameError::InvalidIdnDomain(detail) => {
                write!(f, "invalid IDN domain: {detail}")
            }
            DomainNameError::NonAsciiLabelSeparator(_) => {
                f.write_str("domain contains a non-ASCII label separator")
            }
            DomainNameError::TooLong => f.write_str("domain exceeds 255 octets on the wire"),
            DomainNameError::NumericTld | DomainNameError::MappedNumericTld => {
                f.write_str("top-level domain cannot be purely numeric")
            }
            DomainNameError::SingleLabelNotReserved(tld) => write!(
                f,
                "single-label domain {tld:?} is only allowed for a reserved TLD"
            ),
            DomainNameError::TargetEmpty => f.write_str("target is empty"),
            DomainNameError::TargetEmptyLabel => f.write_str("target has an empty label"),
            DomainNameError::TargetLabelNotEncodable(label) => {
                write!(f, "target label {label} cannot be encoded as IDNA ASCII")
            }
            DomainNameError::TargetLabelSeparator(label) => {
                write!(
                    f,
                    "target label {label} contains a non-ASCII label separator"
                )
            }
            DomainNameError::TargetLabelTooLong => f.write_str("target has a label over 63 octets"),
            DomainNameError::TargetLabelUnsafe(label) => write!(
                f,
                "target label {label} has characters the resolver cannot parse"
            ),
            DomainNameError::TargetTooLong => f.write_str("target exceeds 255 octets on the wire"),
            DomainNameError::TargetUnparsable => {
                f.write_str("target has escapes the resolver cannot parse")
            }
        }
    }
}

impl std::error::Error for DomainNameError {}

pub fn is_reserved_tld(label: &str) -> bool {
    RESERVED_TLDS.contains(&label)
}

/// True when an exact override at `apex` also claims the names under it. A
/// single label that is not a reserved TLD may be a delegated public TLD, so
/// claiming its subnames would answer NXDOMAIN for that whole TLD.
pub fn claims_subnames(apex: &str) -> bool {
    apex.contains('.') || is_reserved_tld(apex)
}

/// Canonical wire form of `input` for `role`: lowercase A-labels without the
/// root dot, with a `*.` prefix kept for wildcard owners. Used for duplicate
/// detection and as the key the resolver stores. An `RdataTarget` returns the
/// form [`validate_rdata_target`] computed.
pub fn canonicalize(input: &str, role: NameRole) -> Result<String, DomainNameError> {
    if role == NameRole::RdataTarget {
        return validate_rdata_target(input);
    }

    // The trim `canonicalName` applied in earlier builds, which on Darwin also
    // removes U+200B.
    let trimmed = crate::whitespace::trim_foundation_whitespace(input);
    if trimmed.is_empty() {
        return Err(DomainNameError::Empty);
    }
    if trimmed.ends_with("..") {
        return Err(DomainNameError::ConsecutiveDots);
    }

    let without_root = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let (prefix, body) = if let Some(body) = without_root.strip_prefix("*.") {
        if role != NameRole::OverrideOwner {
            return Err(DomainNameError::WildcardNotAllowed);
        }
        ("*.", body)
    } else {
        ("", without_root)
    };

    if body.is_empty() || body.contains('*') || body.contains("..") {
        return Err(DomainNameError::InvalidDomain);
    }

    let ascii = if body.is_ascii() {
        // Characters first and lengths second, over all labels, so the label
        // reported is the one the App reports.
        if let Some(label) = body.split('.').find(|label| {
            label.is_empty()
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        }) {
            return Err(DomainNameError::InvalidAsciiLabel(label.to_string()));
        }
        if body.split('.').any(|label| label.len() > 63) {
            return Err(DomainNameError::AsciiLabelTooLong);
        }
        body.to_ascii_lowercase()
    } else {
        idna::domain_to_ascii_strict(body)
            .map_err(|error| DomainNameError::InvalidIdnDomain(error.to_string()))?
            .to_ascii_lowercase()
    };

    // IDNA maps U+3002 / U+FF0E / U+FF61 onto '.', which would turn a single
    // mistyped label into a multi-label name. The App rejects those code
    // points outright, so a changed separator count is rejected here too.
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() != body.split('.').count() {
        let label = body
            .split('.')
            .find(|label| label.contains(['\u{3002}', '\u{FF0E}', '\u{FF61}']))
            .unwrap_or(body);
        return Err(DomainNameError::NonAsciiLabelSeparator(label.to_string()));
    }

    // `*` is a label of its own, so a wildcard owner spends two more octets
    // than the base name it was stripped from.
    let wildcard_octets = if prefix.is_empty() { 0 } else { 2 };
    if wire_length(&labels) + wildcard_octets > 255 {
        return Err(DomainNameError::TooLong);
    }

    let tld = labels[labels.len() - 1];
    if !tld.is_empty() && tld.bytes().all(|byte| byte.is_ascii_digit()) {
        let typed_tld = body.rsplit('.').next().unwrap_or(body);
        return Err(if typed_tld.is_ascii() {
            DomainNameError::NumericTld
        } else {
            DomainNameError::MappedNumericTld
        });
    }
    let single_label_host = prefix.is_empty() && role == NameRole::OverrideOwner;
    if labels.len() == 1 && !single_label_host && !is_reserved_tld(tld) {
        return Err(DomainNameError::SingleLabelNotReserved(tld.to_string()));
    }

    Ok(format!("{prefix}{ascii}"))
}

/// Admission gate for a name inside RDATA (CNAME, PTR, NS, MX). Returns the
/// lowercase A-label form joined by `.`, without the root dot.
///
/// Applies what hickory's `Name` parser enforces on the form the resolver
/// builds: no empty label (one trailing root dot is presentation syntax and is
/// dropped first), at most 63 octets per label and 255 on the wire, and only
/// the characters hickory's `is_safe_ascii` accepts. A non-ASCII label is
/// encoded with the UTS-46 flags of hickory's `Label::from_utf8`, so a code
/// point UTS-46 maps (`Ａ`, `K` U+212A) folds the way the resolver folds it.
///
/// A presentation escape (`\.`, `\065`) decides for itself where labels start
/// and end, so the text split on every `.` is not the list of labels hickory
/// builds. Such a value skips the character check on that split, keeps the
/// empty-label, length and encoding checks on it, and must also be a name
/// hickory's parser builds from the whole value, escapes decoded and the final
/// dot read as root only when it is not escaped ([`hickory_parses_escaped`]).
/// In that split only a part holding non-ASCII text is encoded. A non-ASCII
/// label must not hold a `\`, because the escape would change what UTS-46 is
/// applied to, and that label is the text between unescaped dots
/// ([`presentation_labels`]), not a part of the split on every `.`.
/// Escape sequences stay verbatim in the returned form.
pub fn validate_rdata_target(value: &str) -> Result<String, DomainNameError> {
    let without_root = value.strip_suffix('.').unwrap_or(value);
    if without_root.is_empty() {
        return Err(DomainNameError::TargetEmpty);
    }
    let escaped = without_root.contains('\\');
    let idna_name = !without_root.is_ascii();
    let mut ascii_labels: Vec<String> = Vec::new();
    for label in without_root.split('.') {
        if label.is_empty() {
            return Err(DomainNameError::TargetEmptyLabel);
        }
        let idna = if escaped {
            !label.is_ascii()
        } else {
            idna_name
        };
        if escaped && idna && label.contains('\\') {
            return Err(DomainNameError::TargetLabelNotEncodable(label.to_string()));
        }
        let ascii = target_ascii_label(label, idna)?;
        if ascii.len() > 63 {
            return Err(DomainNameError::TargetLabelTooLong);
        }
        if !escaped && !is_safe_target_label(&ascii) {
            return Err(DomainNameError::TargetLabelUnsafe(label.to_string()));
        }
        ascii_labels.push(ascii);
    }
    if wire_length(&ascii_labels) > 255 {
        return Err(DomainNameError::TargetTooLong);
    }
    if escaped {
        // The split on every `.` above can cut a DNS label at an escaped dot
        // and hide the `\` from its non-ASCII half (`host\.café`).
        if let Some(label) = presentation_labels(value)
            .into_iter()
            .find(|label| !label.is_ascii() && label.contains('\\'))
        {
            return Err(DomainNameError::TargetLabelNotEncodable(label.to_string()));
        }
    }
    if escaped && !hickory_parses_escaped(value) {
        return Err(DomainNameError::TargetUnparsable);
    }
    Ok(ascii_labels.join("."))
}

/// The labels of presentation text as typed, escapes kept: split on the dots
/// no `\` escapes, with a final unescaped dot read as the root. Only the
/// character right after a `\` can be a dot, so a numeric escape needs no
/// more than that one character skipped.
fn presentation_labels(text: &str) -> Vec<&str> {
    let mut labels = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (index, ch) in text.char_indices() {
        match ch {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '.' => {
                labels.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        labels.push(&text[start..]);
    }
    labels
}

/// hickory's `Name::from_str` on presentation text with escapes: decode the
/// escapes and split on the unescaped dots the way `Name::from_encoded_str`
/// does, then accept the labels as `Label::from_utf8` would, or as
/// `Label::from_ascii` would for the all-ASCII fallback of `from_str_relaxed`.
/// `text` keeps its final dot, which is the root only when it is not escaped.
fn hickory_parses_escaped(text: &str) -> bool {
    let Some(labels) = hickory_presentation_labels(text) else {
        return false;
    };
    let encoded: Option<Vec<String>> = if labels.iter().all(|label| label.is_ascii()) {
        labels
            .iter()
            .map(|label| hickory_ascii_label(label).then(|| label.clone()))
            .collect()
    } else {
        labels
            .iter()
            .map(|label| hickory_utf8_label(label))
            .collect()
    };
    encoded.is_some_and(|labels| wire_length(&labels) <= 255)
}

/// `Name::from_encoded_str`'s label split. hickory reads `\` followed by a
/// numeric character as three octal digits, and anything else after `\` as
/// that literal character. An escape the text ends inside is dropped, as
/// hickory drops it, so `a\` and `a\06` both parse as `a`.
fn hickory_presentation_labels(text: &str) -> Option<Vec<String>> {
    let mut labels = Vec::new();
    let mut label = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '.' => labels.push(std::mem::take(&mut label)),
            '\\' => {
                let Some(first) = chars.next() else { break };
                if !first.is_numeric() {
                    label.push(first);
                    continue;
                }
                let mut value = first.to_digit(8)?;
                let mut complete = true;
                for _ in 0..2 {
                    let Some(next) = chars.next() else {
                        complete = false;
                        break;
                    };
                    if !next.is_numeric() {
                        return None;
                    }
                    value = value * 8 + next.to_digit(8)?;
                }
                if !complete {
                    break;
                }
                label.push(char::from_u32(value)?);
            }
            ch if !ch.is_control() && !ch.is_whitespace() => label.push(ch),
            _ => return None,
        }
    }
    if !label.is_empty() {
        labels.push(label);
    }
    Some(labels)
}

/// `Label::from_ascii`: 1 to 63 ASCII octets of `is_safe_ascii`, which in
/// presentation text also allows an escaped `.`.
fn hickory_ascii_label(label: &str) -> bool {
    label == "*"
        || (!label.is_empty()
            && label.len() <= 63
            && label.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphanumeric()
                    || byte == b'_'
                    || byte == b'.'
                    || (byte == b'-' && index > 0)
                    || (byte == b'*' && index == 0)
            }))
}

/// `Label::from_utf8`, returning the label it builds.
fn hickory_utf8_label(label: &str) -> Option<String> {
    if label == "*" {
        return Some(label.to_string());
    }
    if label.starts_with('_') {
        return (label.is_ascii() && hickory_ascii_label(label)).then(|| label.to_string());
    }
    let encoded = Uts46::new()
        .to_ascii(
            label.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Allow,
            DnsLength::Ignore,
        )
        .ok()?;
    hickory_ascii_label(&encoded).then(|| encoded.into_owned())
}

/// A-label form of one RDATA target label, following hickory's
/// `Name::from_str`. An all-ASCII name is only lowercased, because hickory
/// falls back to its ASCII parser when IDNA refuses one. Once any label holds
/// non-ASCII text that fallback cannot succeed, so every label goes through
/// `Label::from_utf8`: the wildcard and `_` labels must be plain ASCII, and
/// every other label, ASCII ones and A-labels included, through UTS-46 with
/// hickory's flags (STD3 deny list, hyphens allowed, length checked by the
/// caller).
fn target_ascii_label(label: &str, idna: bool) -> Result<String, DomainNameError> {
    if !idna || label == "*" || label.starts_with('_') {
        if !label.is_ascii() {
            return Err(DomainNameError::TargetLabelNotEncodable(label.to_string()));
        }
        return Ok(label.to_ascii_lowercase());
    }
    let encoded = Uts46::new()
        .to_ascii(
            label.as_bytes(),
            AsciiDenyList::STD3,
            Hyphens::Allow,
            DnsLength::Ignore,
        )
        .map_err(|_| DomainNameError::TargetLabelNotEncodable(label.to_string()))?;
    // UTS-46 deletes some code points (U+00AD SOFT HYPHEN), which can leave
    // nothing of the label.
    if encoded.is_empty() {
        return Err(DomainNameError::TargetLabelNotEncodable(label.to_string()));
    }
    // U+3002, U+FF0E and U+FF61 map onto '.', which hickory would keep as a
    // dot inside one label. Owners refuse a changed label count, and so do
    // targets.
    if encoded.contains('.') {
        return Err(DomainNameError::TargetLabelSeparator(label.to_string()));
    }
    Ok(encoded.to_ascii_lowercase())
}

/// hickory's `is_safe_ascii` on an A-label: ASCII alphanumerics, `_` anywhere
/// (SRV-style labels), `-` anywhere but first, `*` only first.
fn is_safe_target_label(label: &str) -> bool {
    label.bytes().enumerate().all(|(index, byte)| {
        byte.is_ascii_alphanumeric()
            || byte == b'_'
            || (byte == b'-' && index > 0)
            || (byte == b'*' && index == 0)
    })
}

/// Wire length of a name already in A-label form: one length octet per label
/// plus the root terminator, the accounting hickory's `Name::extend_name`
/// applies before enforcing `Name::MAX_LENGTH`.
fn wire_length<S: AsRef<str>>(labels: &[S]) -> usize {
    labels
        .iter()
        .map(|label| label.as_ref().len() + 1)
        .sum::<usize>()
        + 1
}

#[cfg(test)]
mod tests;
