// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Semantic admission of the overrides and forward zones the resolver
//! publishes.
//!
//! One implementation serves both sides of `state.json`: the writers (App and
//! Agent, through the `policy_*` ops) run it before committing, and the
//! resolver runs it in `policy::build_snapshot` before publishing. A policy
//! the writers accept therefore cannot be refused by these rules when the
//! resolver replays it, which would otherwise block the next start.
//!
//! What stays out of here is RDATA presentation parsing. For a record type
//! without a rule below (`CAA`, `HTTPS`, `TLSA`, ...) only the type name is
//! checked offline. The resolver parses the value with hickory when it applies
//! the snapshot, and a value hickory refuses rejects the whole snapshot while
//! the previous one stays published.
//!
//! The first rejected record aborts the candidate, every enabled override is
//! checked before any zone, and each rejection names the record as the user
//! wrote it: `override <domain> <qtype>: <reason>` or
//! `forward zone <domain>: <reason>`. The texts are shown in Settings and in
//! save rejections, so they are part of the contract
//! (`Tests/Fixtures/config-abi/validate-policy_validate_semantic.json`).

use crate::address::{self, UnusableTargetKind};
use crate::domain_name::{self, NameRole};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fmt;

/// Record types hickory 0.26 `RecordType::from_str` can name. Any other type
/// would fail the resolver's generic parser and reject the snapshot.
pub const NAMEABLE_RECORD_TYPES: [&str; 36] = [
    "A",
    "AAAA",
    "ANAME",
    "ANY",
    "AXFR",
    "CAA",
    "CDNSKEY",
    "CDS",
    "CERT",
    "CNAME",
    "CSYNC",
    "DNSKEY",
    "DS",
    "HINFO",
    "HTTPS",
    "KEY",
    "MX",
    "NAPTR",
    "NS",
    "NSEC",
    "NSEC3",
    "NSEC3PARAM",
    "NULL",
    "OPENPGPKEY",
    "PTR",
    "RRSIG",
    "SIG",
    "SMIMEA",
    "SOA",
    "SRV",
    "SSHFP",
    "SVCB",
    "TLSA",
    "TSIG",
    "TXT",
    "*",
];

/// Preference of an MX override written as a bare host name.
pub const DEFAULT_MX_PREFERENCE: u16 = 10;

/// The preference of an MX override, read as earlier builds read it: Swift's
/// `UInt16(_:)` in the save gate and `Int(_:)` in `0...65535` in the editor,
/// which accept the same text. That is an optional `+` or `-`, then ASCII
/// digits with any number of leading zeros. A `-` is only valid on zero, so
/// `-0` is preference 0. `u16::from_str` refuses `-0`, and a stored `-0` would
/// then block every later save.
pub fn parse_mx_preference(text: &str) -> Option<u16> {
    let (negative, digits) = match text.as_bytes().first() {
        Some(b'-') => (true, &text[1..]),
        Some(b'+') => (false, &text[1..]),
        _ => (false, text),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let preference: u16 = digits.parse().ok()?;
    (!negative || preference == 0).then_some(preference)
}

/// Largest TXT override value, in UTF-8 bytes: one character-string.
pub const MAX_TXT_BYTES: usize = 255;

/// Why a candidate policy cannot be published. `Display` is the full
/// user-visible text, record identification included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemanticRejection(String);

impl SemanticRejection {
    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SemanticRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SemanticRejection {}

/// One override as the resolver receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeOverride {
    pub domain: String,
    pub qtype: String,
    pub value: String,
}

/// One forward zone as the resolver receives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeZone {
    pub domain: String,
    #[serde(rename = "forwardIP")]
    pub forward_ip: String,
}

/// The document `dns_apply_policy_snapshot` reads: enabled entries only, in
/// document order, names as written.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSnapshot {
    #[serde(default)]
    pub overrides: Vec<RuntimeOverride>,
    #[serde(default, rename = "forwardZones")]
    pub forward_zones: Vec<RuntimeZone>,
}

/// An override as `state.json` stores it, reduced to what the rules read.
#[derive(Debug, Clone, Copy)]
pub struct OverrideInput<'a> {
    pub domain: &'a str,
    pub qtype: &'a str,
    pub value: &'a str,
    pub enabled: bool,
}

/// A forward zone as `state.json` stores it, reduced to what the rules read.
#[derive(Debug, Clone, Copy)]
pub struct ZoneInput<'a> {
    pub domain: &'a str,
    pub forward_ip: &'a str,
    pub enabled: bool,
}

impl RuntimeSnapshot {
    /// The explicit `dnsOverrides`/`customZones` to `overrides`/`forwardZones`
    /// conversion: a disabled entry is never handed to the resolver.
    pub fn from_entries(overrides: &[OverrideInput<'_>], zones: &[ZoneInput<'_>]) -> Self {
        Self {
            overrides: overrides
                .iter()
                .filter(|entry| entry.enabled)
                .map(|entry| RuntimeOverride {
                    domain: entry.domain.to_string(),
                    qtype: entry.qtype.to_string(),
                    value: entry.value.to_string(),
                })
                .collect(),
            forward_zones: zones
                .iter()
                .filter(|entry| entry.enabled)
                .map(|entry| RuntimeZone {
                    domain: entry.domain.to_string(),
                    forward_ip: entry.forward_ip.to_string(),
                })
                .collect(),
        }
    }

    /// The first rejected record, or `None` when every rule passes.
    pub fn first_rejection(&self) -> Option<SemanticRejection> {
        let mut admission = PolicyAdmission::default();
        for record in &self.overrides {
            if let Err(rejection) =
                admission.accept_override(&record.domain, &record.qtype, &record.value)
            {
                return Some(rejection);
            }
        }
        for record in &self.forward_zones {
            if let Err(rejection) = admission.accept_zone(&record.domain, &record.forward_ip) {
                return Some(rejection);
            }
        }
        None
    }
}

/// The first rejected enabled record of a configuration, or `None`.
pub fn first_rejection(
    overrides: &[OverrideInput<'_>],
    zones: &[ZoneInput<'_>],
) -> Option<SemanticRejection> {
    RuntimeSnapshot::from_entries(overrides, zones).first_rejection()
}

/// The owner bookkeeping of one candidate walk. Only an accepted record is
/// recorded, so a rejected one cannot make a later record look like a
/// duplicate or a CNAME conflict. Overrides must all be offered before zones.
#[derive(Debug, Default)]
pub struct PolicyAdmission {
    override_keys: HashSet<(String, String)>,
    cname_owners: HashSet<String>,
    other_owners: HashSet<String>,
    zone_apexes: HashSet<String>,
}

impl PolicyAdmission {
    /// Admits one enabled override and returns its canonical owner. Checks
    /// the value, then the owner, then duplicates and CNAME exclusivity, so
    /// the reason is always about the first rule the record breaks.
    pub fn accept_override(
        &mut self,
        domain: &str,
        qtype: &str,
        value: &str,
    ) -> Result<String, SemanticRejection> {
        if let Some(reason) = override_value_rejection(qtype, value) {
            return Err(identify_override(domain, qtype, reason));
        }
        self.accept_override_owner(domain, qtype)
    }

    /// The owner half of [`accept_override`], for a caller that has already
    /// checked the value with [`override_value_rejection`].
    ///
    /// [`accept_override`]: PolicyAdmission::accept_override
    pub fn accept_override_owner(
        &mut self,
        domain: &str,
        qtype: &str,
    ) -> Result<String, SemanticRejection> {
        let identify = |reason: String| identify_override(domain, qtype, reason);
        let owner = domain_name::canonicalize(domain, NameRole::OverrideOwner)
            .map_err(|error| identify(error.app_reason()))?;
        let key = (owner.clone(), qtype.to_string());
        if self.override_keys.contains(&key) {
            return Err(identify("duplicate entry".to_string()));
        }
        let (conflicting, own) = if qtype == "CNAME" {
            (&self.other_owners, &mut self.cname_owners)
        } else {
            (&self.cname_owners, &mut self.other_owners)
        };
        if conflicting.contains(&owner) {
            return Err(identify(format!(
                "CNAME cannot coexist with other records at {domain}"
            )));
        }
        own.insert(owner.clone());
        self.override_keys.insert(key);
        Ok(owner)
    }

    /// Admits one enabled forward zone and returns its canonical apex. A
    /// duplicate apex is reported before its target.
    pub fn accept_zone(
        &mut self,
        domain: &str,
        forward_ip: &str,
    ) -> Result<String, SemanticRejection> {
        let identify =
            |reason: String| SemanticRejection(format!("forward zone {domain}: {reason}"));
        let apex = domain_name::canonicalize(domain, NameRole::ForwardZone)
            .map_err(|error| identify(error.app_reason()))?;
        if self.zone_apexes.contains(&apex) {
            return Err(identify("duplicate entry".to_string()));
        }
        forward_target_rejection(forward_ip).map_or(Ok(()), |reason| Err(identify(reason)))?;
        self.zone_apexes.insert(apex.clone());
        Ok(apex)
    }
}

fn identify_override(domain: &str, qtype: &str, reason: String) -> SemanticRejection {
    SemanticRejection(format!("override {domain} {qtype}: {reason}"))
}

/// The offline value rules of an override, by record type, or `None` when
/// the value passes. `SRV` is refused because its owner needs underscore
/// labels that owners never accept, so an SRV override could never be
/// addressed. A type without a rule here only has to be nameable: hickory
/// parses its value when the resolver applies the snapshot.
pub fn override_value_rejection(qtype: &str, value: &str) -> Option<String> {
    match qtype {
        "A" => address::parse_ip_address(value)
            .filter(std::net::IpAddr::is_ipv4)
            .is_none()
            .then(|| format!("invalid A value {value}: not an IPv4 address")),
        "AAAA" => address::parse_ip_address(value)
            .filter(std::net::IpAddr::is_ipv6)
            .is_none()
            .then(|| format!("invalid AAAA value {value}: not an IPv6 address")),
        "CNAME" | "PTR" | "NS" => target_rejection(qtype, value),
        "MX" => {
            let parts: Vec<&str> = value.split_whitespace().collect();
            match parts.as_slice() {
                [host] => target_rejection(qtype, host),
                [preference, host] => match parse_mx_preference(preference) {
                    Some(_) => target_rejection(qtype, host),
                    None => Some(format!("invalid MX preference {preference}")),
                },
                _ => Some("MX: [priority] hostname".to_string()),
            }
        }
        "TXT" => (value.len() > MAX_TXT_BYTES)
            .then(|| format!("TXT value exceeds {MAX_TXT_BYTES} UTF-8 bytes")),
        "SRV" => Some("SRV overrides are not supported".to_string()),
        other => {
            (!NAMEABLE_RECORD_TYPES.contains(&other)).then(|| format!("unsupported qtype {other}"))
        }
    }
}

fn target_rejection(qtype: &str, target: &str) -> Option<String> {
    domain_name::validate_rdata_target(target)
        .err()
        .map(|error| format!("{qtype} {error}"))
}

/// An unspecified, IPv4 broadcast or multicast target can never answer, so it
/// would black-hole the routed namespace.
fn forward_target_rejection(forward_ip: &str) -> Option<String> {
    let Some(ip) = address::parse_ip_address(forward_ip) else {
        return Some(format!("invalid forward target {forward_ip}"));
    };
    address::unusable_kind(ip)
        .map(|kind: UnusableTargetKind| format!("forward target {forward_ip} is a {kind} address"))
}

#[cfg(test)]
pub(crate) mod tests;
