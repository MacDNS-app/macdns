// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The checks the App runs while the user types: domains, IP addresses and the
//! public-TLD warning, with the messages Settings shows.
//!
//! A domain must pass the App's own rules, in the App's order so the first
//! fault named stays the one users have always seen, and then
//! [`domain_name::canonicalize`], the gate the resolver applies before it
//! publishes a policy. The App is never more lenient than the resolver, and on
//! non-ASCII text it follows the resolver's UTS-46 verdict. It stays stricter
//! on whitespace, which the resolver trims but the save gate refuses: a name
//! that starts or ends with Darwin whitespace, U+200B included, is refused even
//! though UTS-46 deletes U+200B.

use crate::address;
use crate::domain_name::{self, DomainNameError, NameRole, RESERVED_TLDS};
use crate::whitespace::is_foundation_whitespace;
use idna::uts46::{AsciiDenyList, DnsLength, Hyphens, Uts46};
use std::net::IpAddr;

mod public_tlds;

pub use public_tlds::PUBLIC_TLDS;

const EMPTY_DOMAIN: &str = "Domain cannot be empty";
const EMPTY_LABEL: &str = "Domain labels cannot be empty (no leading, trailing or repeated dots)";
const EDGE_HYPHEN: &str = "Domain labels cannot start or end with hyphen";
const INVALID_CHARACTERS: &str =
    "Domain contains invalid characters (only letters, numbers, and hyphens allowed)";
const LABEL_TOO_LONG: &str = "Each domain label must be 1-63 octets after IDNA encoding";
const NUMERIC_TLD: &str = "Top-level domain cannot be purely numeric";
const NOT_ENCODABLE: &str = "Domain cannot be encoded as IDNA ASCII";
const TOO_LONG: &str = "Domain name too long (max 255 octets on the wire)";
const EMPTY_WILDCARD: &str = "Wildcard domain cannot be empty after *.";

/// U+3002, U+FF0E and U+FF61, which UTS-46 maps onto `.`.
const NON_ASCII_FULL_STOPS: [char; 3] = ['\u{3002}', '\u{FF0E}', '\u{FF61}'];

/// Validates a domain typed into Settings. A leading `*.` makes it a
/// wildcard, whose base may be a single label only for a reserved TLD.
/// `allows_single_label_host` accepts any exact single-label name such as
/// `server`, which only override owners allow.
pub fn validate_domain(domain: &str, allows_single_label_host: bool) -> Result<(), String> {
    if domain.is_empty() {
        return Err(EMPTY_DOMAIN.to_string());
    }
    let edges = Edges {
        leading: domain.starts_with(is_foundation_whitespace),
        trailing: domain.ends_with(is_foundation_whitespace),
    };
    let (wildcard, role) = match domain.strip_prefix("*.") {
        Some(base) => {
            validate_wildcard_base(base, edges)?;
            (true, NameRole::OverrideOwner)
        }
        None => {
            validate_exact(domain, allows_single_label_host, edges)?;
            let role = if allows_single_label_host {
                NameRole::OverrideOwner
            } else {
                NameRole::ForwardZone
            };
            (false, role)
        }
    };
    domain_name::canonicalize(domain, role)
        .map(|_| ())
        .map_err(|error| resolver_message(&error, wildcard))
}

/// Whether the whole name starts or ends with whitespace the save gate refuses
/// (`policy_structural`). Only U+200B gets past [`is_label_character`], which
/// keeps it inside a label because UTS-46 deletes it there.
#[derive(Clone, Copy)]
struct Edges {
    leading: bool,
    trailing: bool,
}

fn validate_exact(
    domain: &str,
    allows_single_label_host: bool,
    edges: Edges,
) -> Result<(), String> {
    let labels: Vec<&str> = strip_root(domain).split('.').collect();
    // Outside override owners a single label would capture a whole TLD.
    if labels.len() == 1 && !allows_single_label_host && !is_reserved_label(labels[0]) {
        return Err(format!(
            "Single-label domains only allowed for: {}",
            RESERVED_TLDS.join(", ")
        ));
    }
    validate_labels(&labels, 0, edges)
}

fn validate_wildcard_base(base: &str, edges: Edges) -> Result<(), String> {
    if base.is_empty() {
        return Err(EMPTY_WILDCARD.to_string());
    }
    let labels: Vec<&str> = strip_root(base).split('.').collect();
    // `*` is a label of its own on the wire.
    validate_labels(&labels, 2, edges)?;
    // A wildcard such as *.com would match every name under the TLD.
    if labels.len() == 1 && !is_reserved_label(labels[0]) {
        return Err(format!(
            "Wildcard '*.{}' not allowed. Single-label wildcards only for: {}",
            labels[0].to_lowercase(),
            RESERVED_TLDS.join(", ")
        ));
    }
    Ok(())
}

/// Per-label rules in label order, then the wire length. Whitespace around
/// the whole name is an invalid character of its first or last label. A label
/// UTS-46 refuses is left to `canonicalize`, which rejects the whole name.
fn validate_labels(labels: &[&str], extra_wire_octets: usize, edges: Edges) -> Result<(), String> {
    let mut wire = 1 + extra_wire_octets;
    let mut encodable = true;
    for (index, label) in labels.iter().enumerate() {
        let is_tld = index == labels.len() - 1;
        if label.is_empty() {
            return Err(EMPTY_LABEL.to_string());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(EDGE_HYPHEN.to_string());
        }
        let surrounding_whitespace = (index == 0 && edges.leading) || (is_tld && edges.trailing);
        if surrounding_whitespace || !label.chars().all(is_label_character) {
            return Err(INVALID_CHARACTERS.to_string());
        }
        let Some(ascii) = encode_label(label) else {
            encodable = false;
            continue;
        };
        if ascii.len() > 63 {
            return Err(LABEL_TOO_LONG.to_string());
        }
        if is_tld && ascii.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(NUMERIC_TLD.to_string());
        }
        wire += ascii.len() + 1;
    }
    if encodable && wire > 255 {
        return Err(TOO_LONG.to_string());
    }
    Ok(())
}

/// ASCII letters, digits and `-`. Other non-ASCII text is UTS-46's to judge,
/// except whitespace and the full stops UTS-46 would turn into a dot.
fn is_label_character(ch: char) -> bool {
    if ch.is_ascii() {
        ch.is_ascii_alphanumeric() || ch == '-'
    } else {
        !ch.is_whitespace() && !NON_ASCII_FULL_STOPS.contains(&ch)
    }
}

fn is_reserved_label(label: &str) -> bool {
    encode_label(label).is_some_and(|ascii| domain_name::is_reserved_tld(&ascii))
}

/// The App's message for a name the resolver refuses after the App's own rules
/// passed, which only happens for non-ASCII text.
fn resolver_message(error: &DomainNameError, wildcard: bool) -> String {
    match error {
        DomainNameError::Empty => EMPTY_DOMAIN.to_string(),
        DomainNameError::ConsecutiveDots | DomainNameError::InvalidDomain => {
            EMPTY_LABEL.to_string()
        }
        DomainNameError::InvalidAsciiLabel(_) | DomainNameError::NonAsciiLabelSeparator(_) => {
            INVALID_CHARACTERS.to_string()
        }
        DomainNameError::AsciiLabelTooLong => LABEL_TOO_LONG.to_string(),
        DomainNameError::TooLong => TOO_LONG.to_string(),
        DomainNameError::NumericTld | DomainNameError::MappedNumericTld => NUMERIC_TLD.to_string(),
        DomainNameError::SingleLabelNotReserved(label) if wildcard => format!(
            "Wildcard '*.{label}' not allowed. Single-label wildcards only for: {}",
            RESERVED_TLDS.join(", ")
        ),
        DomainNameError::SingleLabelNotReserved(_) => format!(
            "Single-label domains only allowed for: {}",
            RESERVED_TLDS.join(", ")
        ),
        _ => NOT_ENCODABLE.to_string(),
    }
}

/// Canonical form used for duplicate detection and the public-TLD warning:
/// one root dot and a `*.` prefix stripped, each label encoded on its own and
/// the prefix put back. It only encodes, so it is computed for invalid input
/// too, and is `None` only when a label cannot be encoded.
///
/// An ASCII label is lowercased. Any other label goes through UTS-46 with the
/// mapping the resolver applies, so `Ａ.example` and `a.example` compare equal
/// here exactly as they collide in the policy snapshot. A label holding a
/// non-ASCII full stop is punycoded as typed instead: mapping would split it
/// into two labels, and the name is refused anyway.
pub fn canonical_host(domain: &str) -> Option<String> {
    let without_root = strip_root(domain);
    let (prefix, body) = match without_root.strip_prefix("*.") {
        Some(body) => ("*.", body),
        None => ("", without_root),
    };
    let labels = body
        .split('.')
        .map(encode_label)
        .collect::<Option<Vec<_>>>()?;
    Some(format!("{prefix}{}", labels.join(".")))
}

/// [`canonical_host`], or the lowercased input when it cannot be encoded.
pub fn comparable_domain(domain: &str) -> String {
    canonical_host(domain).unwrap_or_else(|| domain.to_lowercase())
}

fn encode_label(label: &str) -> Option<String> {
    if label.is_ascii() {
        return Some(label.to_ascii_lowercase());
    }
    if label.contains(NON_ASCII_FULL_STOPS) {
        return idna::punycode::encode_str(&label.to_lowercase()).map(|code| format!("xn--{code}"));
    }
    let encoded = Uts46::new()
        .to_ascii(
            label.as_bytes(),
            AsciiDenyList::EMPTY,
            Hyphens::Allow,
            DnsLength::Ignore,
        )
        .ok()?;
    // UTS-46 deletes some code points, which can leave nothing of the label.
    (!encoded.is_empty()).then(|| encoded.to_ascii_lowercase())
}

fn strip_root(domain: &str) -> &str {
    domain.strip_suffix('.').unwrap_or(domain)
}

/// An IPv4 address for an `A` record: exactly four strict octets.
pub fn validate_ipv4(value: &str) -> Result<(), String> {
    parse_ipv4(value).map(|_| ())
}

fn parse_ipv4(value: &str) -> Result<IpAddr, String> {
    // BSD reads 120.0.2 as 120.0.0.2. MacDNS does not.
    if value.split('.').count() != 4 {
        return Err("IPv4 must have 4 octets (e.g., 192.168.1.1)".to_string());
    }
    match address::parse_ip_address(value) {
        Some(ip @ IpAddr::V4(_)) => Ok(ip),
        _ => Err("Invalid IPv4 address".to_string()),
    }
}

/// An IPv6 address for an `AAAA` record. A zone ID has no meaning in DNS data.
pub fn validate_ipv6(value: &str) -> Result<(), String> {
    if value.contains('%') {
        return Err("IPv6 zone IDs (%interface) not allowed for DNS".to_string());
    }
    match address::parse_ip_address(value) {
        Some(IpAddr::V6(_)) => Ok(()),
        _ => Err("Invalid IPv6 address".to_string()),
    }
}

/// An address a forward zone can send queries to. An unspecified, IPv4
/// broadcast or multicast address never answers and would black-hole the
/// routed names until the forward timeout. Loopback and host-owned addresses
/// stay valid, because a local resolver may listen on port 53.
pub fn validate_forward_target(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err("IP address cannot be empty".to_string());
    }
    let ip = if value.contains(':') {
        match address::parse_ip_address(value) {
            Some(ip @ IpAddr::V6(_)) => ip,
            _ => return Err("Invalid IP address".to_string()),
        }
    } else {
        parse_ipv4(value)?
    };
    match address::unusable_kind(ip) {
        Some(kind) => Err(format!("Forward target cannot be a {kind} address")),
        None => Ok(()),
    }
}

/// Non-blocking warning for an exact single-label override owner that is also
/// a delegated public TLD. The resolver answers such an owner only for the
/// bare name, so names under the TLD keep resolving.
pub fn public_tld_warning(domain: &str) -> Option<String> {
    let label = canonical_host(domain)?;
    if label.contains('.') || PUBLIC_TLDS.binary_search(&label.as_str()).is_err() {
        return None;
    }
    Some(format!(
        "\"{label}\" is also a public top-level domain. Only the bare name {label} is overridden. Sites under .{label} keep resolving."
    ))
}

#[cfg(test)]
mod tests;
