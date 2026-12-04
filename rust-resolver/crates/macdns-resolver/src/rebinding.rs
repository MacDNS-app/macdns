// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::{SvcParamKey, SvcParamValue, SVCB};
use hickory_proto::rr::{RData, Record, RecordType};
use macdns_config::domain_name::{self, NameRole};
use macdns_config::ui_validation;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Address spaces that public DNS answers must not resolve to when DNS
/// rebinding protection is active for that range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RebindingRange {
    Rfc1918_10,
    Rfc1918_172,
    Rfc1918_192,
    Cgnat,
    Loopback,
    LinkLocal,
    Ipv6Ula,
    SpecialUse,
}

impl RebindingRange {
    pub fn parse_id(raw: &str) -> Option<Self> {
        match raw {
            "rfc1918_10" => Some(Self::Rfc1918_10),
            "rfc1918_172" => Some(Self::Rfc1918_172),
            "rfc1918_192" => Some(Self::Rfc1918_192),
            "cgnat" => Some(Self::Cgnat),
            "loopback" => Some(Self::Loopback),
            "link_local" => Some(Self::LinkLocal),
            "ipv6_ula" => Some(Self::Ipv6Ula),
            "special_use" => Some(Self::SpecialUse),
            _ => None,
        }
    }

    const fn bit(self) -> u8 {
        match self {
            Self::Rfc1918_10 => 1 << 0,
            Self::Rfc1918_172 => 1 << 1,
            Self::Rfc1918_192 => 1 << 2,
            Self::Cgnat => 1 << 3,
            Self::Loopback => 1 << 4,
            Self::LinkLocal => 1 << 5,
            Self::Ipv6Ula => 1 << 6,
            Self::SpecialUse => 1 << 7,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Rfc1918_10 => "10.0.0.0/8",
            Self::Rfc1918_172 => "172.16.0.0/12",
            Self::Rfc1918_192 => "192.168.0.0/16",
            Self::Cgnat => "100.64.0.0/10",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link-local",
            Self::Ipv6Ula => "fc00::/7",
            Self::SpecialUse => "special-use",
        }
    }
}

/// Bitmask of [`RebindingRange`] values blocked on public responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RebindingRangeSet(u8);

impl RebindingRangeSet {
    pub const EMPTY: Self = Self(0);
    pub const ALL: Self = Self(u8::MAX);

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, range: RebindingRange) -> bool {
        (self.0 & range.bit()) != 0
    }

    pub fn insert(&mut self, range: RebindingRange) {
        self.0 |= range.bit();
    }

    pub fn from_ids<S: AsRef<str>>(ids: &[S]) -> Self {
        let mut set = Self::EMPTY;
        for raw in ids {
            if let Some(range) = RebindingRange::parse_id(raw.as_ref()) {
                set.insert(range);
            }
        }
        set
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RebindingDomainRule {
    /// Exact name and all of its subdomains (e.g. `corp.example`).
    DomainAndSubdomains(String),
    /// Strict subdomains only (e.g. `*.plex.direct` stored as `plex.direct`).
    WildcardSubdomains(String),
}

impl RebindingDomainRule {
    pub fn parse(raw: &str) -> Option<Self> {
        if ui_validation::validate_domain(raw, false).is_err() {
            return None;
        }
        if raw.starts_with("*.") {
            let canonical = domain_name::canonicalize(raw, NameRole::OverrideOwner).ok()?;
            let base = canonical.strip_prefix("*.")?.trim_end_matches('.');
            if base.is_empty() {
                return None;
            }
            Some(Self::WildcardSubdomains(base.to_owned()))
        } else {
            let canonical = domain_name::canonicalize(raw, NameRole::ForwardZone).ok()?;
            let exact = canonical.trim_end_matches('.');
            if exact.is_empty() {
                return None;
            }
            Some(Self::DomainAndSubdomains(exact.to_owned()))
        }
    }

    fn matches(&self, normalized_domain: &str) -> bool {
        match self {
            Self::DomainAndSubdomains(base) => {
                normalized_domain == base || has_label_suffix(normalized_domain, base)
            }
            Self::WildcardSubdomains(base) => has_label_suffix(normalized_domain, base),
        }
    }
}

fn has_label_suffix(domain: &str, base: &str) -> bool {
    domain.len() > base.len()
        && domain.ends_with(base)
        && domain.as_bytes()[domain.len() - base.len() - 1] == b'.'
}

/// Active DNS rebinding protection policy applied to public upstream answers.
/// Internal probes (`probe.rs`) and DNS64 (`dns64.rs`) keep using
/// [`ip_is_rebindable`] regardless of user settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RebindingPolicy {
    pub enabled: bool,
    pub blocked_ranges: RebindingRangeSet,
    pub allowed_domains: Vec<RebindingDomainRule>,
}

impl Default for RebindingPolicy {
    fn default() -> Self {
        Self::strict_all()
    }
}

impl RebindingPolicy {
    pub fn strict_all() -> Self {
        Self {
            enabled: true,
            blocked_ranges: RebindingRangeSet::ALL,
            allowed_domains: Vec::new(),
        }
    }

    pub fn from_raw<R: AsRef<str>, D: AsRef<str>>(
        enabled: bool,
        blocked_range_ids: &[R],
        allowed_domains: &[D],
    ) -> Self {
        let mut parsed_domains: Vec<RebindingDomainRule> = allowed_domains
            .iter()
            .filter_map(|raw| {
                let parsed = RebindingDomainRule::parse(raw.as_ref());
                if parsed.is_none() {
                    log::warn!(
                        "rebinding: ignoring invalid allowed domain entry {:?}",
                        raw.as_ref()
                    );
                }
                parsed
            })
            .collect();
        parsed_domains.sort();
        parsed_domains.dedup();
        Self {
            enabled,
            blocked_ranges: RebindingRangeSet::from_ids(blocked_range_ids),
            allowed_domains: parsed_domains,
        }
    }

    pub fn is_domain_allowed(&self, domain: &str) -> bool {
        if self.allowed_domains.is_empty() {
            return false;
        }
        let trimmed = domain.trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let normalized = trimmed.to_ascii_lowercase();
        self.allowed_domains
            .iter()
            .any(|rule| rule.matches(&normalized))
    }

    pub fn blocked_range_for(&self, ip: &IpAddr) -> Option<RebindingRange> {
        if !self.enabled || self.blocked_ranges.is_empty() {
            return None;
        }
        classify_ip(ip).filter(|range| self.blocked_ranges.contains(*range))
    }
}

/// Classifies an IP address into its private/special-use rebinding range, or
/// `None` for routable public space (and multicast).
pub fn classify_ip(ip: &IpAddr) -> Option<RebindingRange> {
    match ip {
        IpAddr::V4(v4) => classify_v4(v4),
        IpAddr::V6(v6) => classify_v6(v6),
    }
}

/// Returns true when the address belongs to a space a legitimate public
/// recursive resolver (Cloudflare/Google/Quad9) should never answer with.
pub fn ip_is_rebindable(ip: &IpAddr) -> bool {
    classify_ip(ip).is_some()
}

fn classify_v4(v4: &Ipv4Addr) -> Option<RebindingRange> {
    let o = v4.octets();
    if o[0] == 10 {
        return Some(RebindingRange::Rfc1918_10);
    }
    if o[0] == 172 && (16..=31).contains(&o[1]) {
        return Some(RebindingRange::Rfc1918_172);
    }
    if o[0] == 192 && o[1] == 168 {
        return Some(RebindingRange::Rfc1918_192);
    }
    if o[0] == 100 && (o[1] & 0xC0) == 64 {
        return Some(RebindingRange::Cgnat);
    }
    if v4.is_loopback() {
        return Some(RebindingRange::Loopback);
    }
    if v4.is_link_local() {
        return Some(RebindingRange::LinkLocal);
    }
    if v4.is_unspecified()
        || v4.is_broadcast()
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] & 0xF0) == 0xF0
    {
        return Some(RebindingRange::SpecialUse);
    }
    None
}

fn classify_v6(v6: &Ipv6Addr) -> Option<RebindingRange> {
    if v6.is_loopback() {
        return Some(RebindingRange::Loopback);
    }
    if v6.is_unspecified() {
        return Some(RebindingRange::SpecialUse);
    }
    // RFC 4291 §2.5.5.2: IPv4-mapped addresses (::ffff:0:0/96).
    if let Some(v4) = v6.to_ipv4_mapped() {
        return classify_v4(&v4);
    }
    if let Some(v4) = embedded_6to4_ipv4(v6) {
        return classify_v4(&v4);
    }
    if let Some(v4) = embedded_nat64_ipv4(v6) {
        return classify_v4(&v4);
    }
    // fc00::/7 unique-local (RFC 4193) and fe80::/10 link-local (RFC 4291).
    if v6.is_unique_local() {
        return Some(RebindingRange::Ipv6Ula);
    }
    if v6.is_unicast_link_local() {
        return Some(RebindingRange::LinkLocal);
    }
    None
}

fn embedded_6to4_ipv4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    if seg[0] != 0x2002 {
        return None;
    }
    Some(Ipv4Addr::new(
        (seg[1] >> 8) as u8,
        seg[1] as u8,
        (seg[2] >> 8) as u8,
        seg[2] as u8,
    ))
}

fn embedded_nat64_ipv4(v6: &Ipv6Addr) -> Option<Ipv4Addr> {
    let seg = v6.segments();
    if seg[..6] != [0x0064, 0xff9b, 0, 0, 0, 0] {
        return None;
    }
    Some(Ipv4Addr::new(
        (seg[6] >> 8) as u8,
        seg[6] as u8,
        (seg[7] >> 8) as u8,
        seg[7] as u8,
    ))
}

#[derive(Debug, Default, Clone, Copy, Eq, PartialEq)]
pub struct RebindingFilterResult {
    pub stripped_addresses: usize,
    pub useful_answer_original: usize,
    pub useful_answer_kept: usize,
    pub first_stripped: Option<(IpAddr, RebindingRange)>,
}

impl RebindingFilterResult {
    pub fn changed(self) -> bool {
        self.stripped_addresses > 0
    }

    pub fn all_useful_answers_stripped(self) -> bool {
        self.changed() && self.useful_answer_original > 0 && self.useful_answer_kept == 0
    }

    /// Short description stored in lookup history `block_rule`, e.g.
    /// `"10.0.0.1 (10.0.0.0/8)"` or `"10.0.0.1 (10.0.0.0/8) +2"`.
    pub fn summary_rule(self) -> String {
        match self.first_stripped {
            Some((ip, range)) if self.stripped_addresses > 1 => {
                format!("{ip} ({}) +{}", range.label(), self.stripped_addresses - 1)
            }
            Some((ip, range)) => format!("{ip} ({})", range.label()),
            None => "private-address".to_owned(),
        }
    }
}

/// Strips every rebindable address from the answer, authority, and additional
/// sections using the strict all-ranges policy.
pub fn filter_rebindable_records(msg: &mut Message) -> RebindingFilterResult {
    filter_rebindable_records_with_policy(msg, "", &RebindingPolicy::strict_all())
}

/// Strips addresses blocked by `policy` for `domain` from the answer,
/// authority, and additional sections.
pub fn filter_rebindable_records_with_policy(
    msg: &mut Message,
    domain: &str,
    policy: &RebindingPolicy,
) -> RebindingFilterResult {
    if !policy.enabled || policy.blocked_ranges.is_empty() || policy.is_domain_allowed(domain) {
        return RebindingFilterResult::default();
    }
    let mut result = RebindingFilterResult::default();
    filter_section(&mut msg.answers, true, policy, &mut result);
    filter_section(&mut msg.authorities, false, policy, &mut result);
    filter_section(&mut msg.additionals, false, policy, &mut result);
    if result.changed() {
        msg.metadata.authentic_data = false;
    }
    result
}

fn filter_section(
    records: &mut Vec<Record>,
    count_useful_answers: bool,
    policy: &RebindingPolicy,
    result: &mut RebindingFilterResult,
) {
    let original = std::mem::take(records);
    for mut rec in original {
        let useful_answer = count_useful_answers && is_useful_answer_record(&rec);
        if useful_answer {
            result.useful_answer_original += 1;
        }
        match filter_record(&mut rec, policy) {
            RebindVerdict::Keep => {}
            RebindVerdict::Rewritten { stripped, first } => {
                result.stripped_addresses += stripped;
                if result.first_stripped.is_none() {
                    result.first_stripped = first;
                }
            }
            RebindVerdict::Drop { stripped, first } => {
                result.stripped_addresses += stripped;
                if result.first_stripped.is_none() {
                    result.first_stripped = first;
                }
                continue;
            }
        }
        if useful_answer {
            result.useful_answer_kept += 1;
        }
        records.push(rec);
    }
}

enum RebindVerdict {
    /// No rebindable address in this record.
    Keep,
    /// Rebindable addressing was removed in place and the rest of the record
    /// is still valid on its own.
    Rewritten {
        stripped: usize,
        first: Option<(IpAddr, RebindingRange)>,
    },
    /// The record cannot be made safe without breaking it, so it is removed.
    Drop {
        stripped: usize,
        first: Option<(IpAddr, RebindingRange)>,
    },
}

fn filter_record(rec: &mut Record, policy: &RebindingPolicy) -> RebindVerdict {
    match &mut rec.data {
        RData::A(a) => {
            let ip = IpAddr::V4(a.0);
            if let Some(range) = policy.blocked_range_for(&ip) {
                RebindVerdict::Drop {
                    stripped: 1,
                    first: Some((ip, range)),
                }
            } else {
                RebindVerdict::Keep
            }
        }
        RData::AAAA(aaaa) => {
            let ip = IpAddr::V6(aaaa.0);
            if let Some(range) = policy.blocked_range_for(&ip) {
                RebindVerdict::Drop {
                    stripped: 1,
                    first: Some((ip, range)),
                }
            } else {
                RebindVerdict::Keep
            }
        }
        RData::HTTPS(https) => filter_svcb(&mut https.0, policy),
        RData::SVCB(svcb) => filter_svcb(svcb, policy),
        _ => RebindVerdict::Keep,
    }
}

/// RFC 9460 §7.3 `ipv4hint`/`ipv6hint` are connection targets, not metadata: a
/// client that trusts them dials the hinted address without ever querying
/// TargetName, so a public name can point browsers at loopback, LAN,
/// link-local, or ULA space while returning no A/AAAA record at all. The hints
/// are filtered exactly like address answers.
///
/// A hint key whose whole list was rebindable is removed. Under RFC 9460 §8
/// every key `mandatory` lists must also be present in the SvcParams, and a
/// client MUST reject the entire RRset when that is broken. Removing a key the
/// record declares mandatory would poison the record's siblings too, so the
/// record is dropped instead of rewritten.
fn filter_svcb(svcb: &mut SVCB, policy: &RebindingPolicy) -> RebindVerdict {
    let mut stripped = 0usize;
    let mut first: Option<(IpAddr, RebindingRange)> = None;
    let mut removed_keys: Vec<SvcParamKey> = Vec::new();

    let original = std::mem::take(&mut svcb.svc_params);
    for (key, mut value) in original {
        let emptied = match &mut value {
            SvcParamValue::Ipv4Hint(hint) => {
                let mut kept = Vec::with_capacity(hint.0.len());
                for a in hint.0.drain(..) {
                    let ip = IpAddr::V4(a.0);
                    if let Some(range) = policy.blocked_range_for(&ip) {
                        stripped += 1;
                        if first.is_none() {
                            first = Some((ip, range));
                        }
                    } else {
                        kept.push(a);
                    }
                }
                hint.0 = kept;
                hint.0.is_empty()
            }
            SvcParamValue::Ipv6Hint(hint) => {
                let mut kept = Vec::with_capacity(hint.0.len());
                for aaaa in hint.0.drain(..) {
                    let ip = IpAddr::V6(aaaa.0);
                    if let Some(range) = policy.blocked_range_for(&ip) {
                        stripped += 1;
                        if first.is_none() {
                            first = Some((ip, range));
                        }
                    } else {
                        kept.push(aaaa);
                    }
                }
                hint.0 = kept;
                hint.0.is_empty()
            }
            _ => false,
        };
        if emptied {
            removed_keys.push(key);
            continue;
        }
        svcb.svc_params.push((key, value));
    }

    if stripped == 0 {
        return RebindVerdict::Keep;
    }
    if svcb_mandatory_broken(&svcb.svc_params, &removed_keys) {
        return RebindVerdict::Drop { stripped, first };
    }
    RebindVerdict::Rewritten { stripped, first }
}

fn svcb_mandatory_broken(
    params: &[(SvcParamKey, SvcParamValue)],
    removed_keys: &[SvcParamKey],
) -> bool {
    if removed_keys.is_empty() {
        return false;
    }
    params.iter().any(|(_, value)| match value {
        SvcParamValue::Mandatory(mandatory) => mandatory
            .0
            .iter()
            .any(|required| removed_keys.contains(required)),
        _ => false,
    })
}

fn is_useful_answer_record(rec: &Record) -> bool {
    !matches!(
        rec.record_type(),
        RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::NSEC3
            | RecordType::SIG
            | RecordType::OPT
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{Name, RData, Record};
    use std::str::FromStr;

    #[test]
    fn ipv4_private_ranges_rebindable() {
        assert!(ip_is_rebindable(&"10.0.0.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"172.20.5.7".parse().unwrap()));
        assert!(ip_is_rebindable(&"192.168.1.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"169.254.10.10".parse().unwrap()));
        assert!(ip_is_rebindable(&"127.0.0.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"0.0.0.0".parse().unwrap()));
        assert!(ip_is_rebindable(&"255.255.255.255".parse().unwrap()));
        assert!(ip_is_rebindable(&"100.64.5.5".parse().unwrap()));
        assert!(ip_is_rebindable(&"100.127.255.254".parse().unwrap()));
    }

    #[test]
    fn ipv4_special_use_ranges_rebindable() {
        assert!(ip_is_rebindable(&"192.0.2.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"198.51.100.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"203.0.113.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"198.18.0.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"198.19.255.254".parse().unwrap()));
        assert!(ip_is_rebindable(&"240.0.0.1".parse().unwrap()));
    }

    #[test]
    fn ipv4_public_allowed() {
        assert!(!ip_is_rebindable(&"8.8.8.8".parse().unwrap()));
        assert!(!ip_is_rebindable(&"1.1.1.1".parse().unwrap()));
        assert!(!ip_is_rebindable(&"93.184.216.34".parse().unwrap()));
        // Just below CGN space (100.64/10), so public.
        assert!(!ip_is_rebindable(&"100.63.255.254".parse().unwrap()));
    }

    #[test]
    fn ipv6_private_ranges_rebindable() {
        assert!(ip_is_rebindable(&"::1".parse().unwrap()));
        assert!(ip_is_rebindable(&"::".parse().unwrap()));
        assert!(ip_is_rebindable(&"fe80::1".parse().unwrap()));
        assert!(ip_is_rebindable(&"fc00::1".parse().unwrap()));
        assert!(ip_is_rebindable(&"fd12:3456::1".parse().unwrap()));
        assert!(ip_is_rebindable(&"febf:ffff::1".parse().unwrap()));
    }

    #[test]
    fn ipv6_public_allowed() {
        assert!(!ip_is_rebindable(&"2001:db8::1".parse().unwrap()));
        assert!(!ip_is_rebindable(&"2606:4700:4700::1111".parse().unwrap()));
        // Just outside fc00::/7 and fe80::/10.
        assert!(!ip_is_rebindable(&"fbff:ffff::1".parse().unwrap()));
        assert!(!ip_is_rebindable(&"fec0::1".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_ipv6_private_is_rebindable() {
        assert!(ip_is_rebindable(&"::ffff:10.0.0.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"::ffff:127.0.0.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"::ffff:169.254.1.1".parse().unwrap()));
        assert!(ip_is_rebindable(&"::ffff:100.64.0.1".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapped_ipv6_public_passes_through() {
        assert!(!ip_is_rebindable(&"::ffff:8.8.8.8".parse().unwrap()));
        assert!(!ip_is_rebindable(&"::ffff:93.184.216.34".parse().unwrap()));
    }

    #[test]
    fn ipv6_6to4_private_embedded_ipv4_is_rebindable() {
        assert!(ip_is_rebindable(&"2002:0a00:0001::1".parse().unwrap()));
        assert!(ip_is_rebindable(&"2002:c0a8:0101::1".parse().unwrap()));
    }

    #[test]
    fn ipv6_6to4_public_embedded_ipv4_passes_through() {
        assert!(!ip_is_rebindable(&"2002:0808:0808::1".parse().unwrap()));
    }

    #[test]
    fn ipv6_nat64_private_embedded_ipv4_is_rebindable() {
        assert!(ip_is_rebindable(&"64:ff9b::0a00:0001".parse().unwrap()));
        assert!(ip_is_rebindable(&"64:ff9b::c0a8:0101".parse().unwrap()));
    }

    #[test]
    fn ipv6_nat64_public_embedded_ipv4_passes_through() {
        assert!(!ip_is_rebindable(&"64:ff9b::0808:0808".parse().unwrap()));
    }

    #[test]
    fn filter_strips_private_and_keeps_public() {
        let name = Name::from_str("example.com.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A("93.184.216.34".parse().unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            name,
            60,
            RData::AAAA(AAAA("::1".parse().unwrap())),
        ));
        let result = filter_rebindable_records(&mut msg);
        assert_eq!(result.useful_answer_original, 3);
        assert_eq!(result.useful_answer_kept, 1);
        assert_eq!(result.stripped_addresses, 2);
        assert_eq!(msg.answers.len(), 1);
    }

    #[test]
    fn filter_keeps_cname_untouched() {
        // CNAME chains are not blocked directly. The downstream resolver
        // re-queries the target and the filter applies there.
        let name = Name::from_str("alias.example.").unwrap();
        let target = Name::from_str("real.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            name,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(target)),
        ));
        let result = filter_rebindable_records(&mut msg);
        assert_eq!(result.useful_answer_original, 1);
        assert_eq!(result.useful_answer_kept, 1);
        assert!(!result.all_useful_answers_stripped());
    }

    #[test]
    fn filter_strips_additional_private_addresses_and_clears_ad() {
        let name = Name::from_str("service.example.").unwrap();
        let mut msg = Message::query();
        msg.metadata.authentic_data = true;
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::MX(hickory_proto::rr::rdata::MX::new(
                10,
                Name::from_str("mail.example.").unwrap(),
            )),
        ));
        msg.add_additional(Record::from_rdata(
            name,
            60,
            RData::A(A("192.168.1.10".parse().unwrap())),
        ));

        let result = filter_rebindable_records(&mut msg);

        assert_eq!(result.stripped_addresses, 1);
        assert_eq!(result.useful_answer_original, 1);
        assert_eq!(result.useful_answer_kept, 1);
        assert_eq!(msg.additionals.len(), 0);
        assert!(!msg.metadata.authentic_data);
    }

    fn svcb_record(name: &Name, params: Vec<(SvcParamKey, SvcParamValue)>) -> Record {
        Record::from_rdata(
            name.clone(),
            60,
            RData::HTTPS(hickory_proto::rr::rdata::HTTPS(SVCB::new(
                1,
                Name::from_str("target.example.").unwrap(),
                params,
            ))),
        )
    }

    fn https_params(msg: &Message) -> &[(SvcParamKey, SvcParamValue)] {
        match &msg.answers[0].data {
            RData::HTTPS(https) => &https.0.svc_params,
            other => panic!("expected HTTPS record, got {other:?}"),
        }
    }

    #[test]
    fn https_hints_lose_only_the_rebindable_addresses() {
        use hickory_proto::rr::rdata::svcb::IpHint;

        let name = Name::from_str("cdn.example.").unwrap();
        let mut msg = Message::query();
        msg.metadata.authentic_data = true;
        msg.add_answer(svcb_record(
            &name,
            vec![
                (SvcParamKey::NoDefaultAlpn, SvcParamValue::NoDefaultAlpn),
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![
                        A("192.168.1.5".parse().unwrap()),
                        A("93.184.216.34".parse().unwrap()),
                    ])),
                ),
                (
                    SvcParamKey::Ipv6Hint,
                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA("::1".parse().unwrap())])),
                ),
            ],
        ));

        let result = filter_rebindable_records(&mut msg);

        assert_eq!(result.stripped_addresses, 2);
        assert_eq!(result.useful_answer_kept, 1);
        assert!(!result.all_useful_answers_stripped());
        assert!(!msg.metadata.authentic_data);
        let params = https_params(&msg);
        assert_eq!(params.len(), 2, "the emptied ipv6hint key must be removed");
        assert!(params.iter().all(|(key, _)| *key != SvcParamKey::Ipv6Hint));
        match &params[1] {
            (SvcParamKey::Ipv4Hint, SvcParamValue::Ipv4Hint(hint)) => {
                assert_eq!(hint.0, vec![A("93.184.216.34".parse().unwrap())]);
            }
            other => panic!("expected the surviving ipv4hint, got {other:?}"),
        }
    }

    #[test]
    fn svcb_record_is_dropped_when_mandatory_names_a_removed_hint() {
        use hickory_proto::rr::rdata::svcb::{IpHint, Mandatory};

        let name = Name::from_str("cdn.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(svcb_record(
            &name,
            vec![
                (
                    SvcParamKey::Mandatory,
                    SvcParamValue::Mandatory(Mandatory(vec![SvcParamKey::Ipv4Hint])),
                ),
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![A("10.0.0.1".parse().unwrap())])),
                ),
            ],
        ));

        let result = filter_rebindable_records(&mut msg);

        assert_eq!(result.stripped_addresses, 1);
        assert!(result.all_useful_answers_stripped());
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn svcb_record_survives_when_mandatory_names_a_surviving_hint() {
        use hickory_proto::rr::rdata::svcb::{IpHint, Mandatory};

        let name = Name::from_str("cdn.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(svcb_record(
            &name,
            vec![
                (
                    SvcParamKey::Mandatory,
                    SvcParamValue::Mandatory(Mandatory(vec![SvcParamKey::Ipv4Hint])),
                ),
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![
                        A("10.0.0.1".parse().unwrap()),
                        A("93.184.216.34".parse().unwrap()),
                    ])),
                ),
            ],
        ));

        let result = filter_rebindable_records(&mut msg);

        assert_eq!(result.stripped_addresses, 1);
        assert_eq!(msg.answers.len(), 1);
        let params = https_params(&msg);
        match &params[1] {
            (SvcParamKey::Ipv4Hint, SvcParamValue::Ipv4Hint(hint)) => {
                assert_eq!(hint.0, vec![A("93.184.216.34".parse().unwrap())]);
            }
            other => panic!("expected the surviving ipv4hint, got {other:?}"),
        }
    }

    #[test]
    fn public_only_https_hints_are_untouched() {
        use hickory_proto::rr::rdata::svcb::IpHint;

        let name = Name::from_str("cdn.example.").unwrap();
        let mut msg = Message::query();
        msg.metadata.authentic_data = true;
        msg.add_answer(svcb_record(
            &name,
            vec![(
                SvcParamKey::Ipv4Hint,
                SvcParamValue::Ipv4Hint(IpHint(vec![A("93.184.216.34".parse().unwrap())])),
            )],
        ));

        let result = filter_rebindable_records(&mut msg);

        assert!(!result.changed());
        assert!(msg.metadata.authentic_data);
        assert_eq!(https_params(&msg).len(), 1);
    }

    #[test]
    fn dnssec_signature_does_not_keep_filtered_address_useful() {
        use hickory_proto::dnssec::rdata::{DNSSECRData, SigInput, RRSIG};
        use hickory_proto::dnssec::Algorithm;
        use hickory_proto::rr::SerialNumber;

        let name = Name::from_str("signed.example.").unwrap();
        let mut msg = Message::query();
        msg.metadata.authentic_data = true;
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));
        let sig_input = SigInput {
            type_covered: RecordType::A,
            algorithm: Algorithm::RSASHA256,
            num_labels: 2,
            original_ttl: 60,
            sig_expiration: SerialNumber::from(0),
            sig_inception: SerialNumber::from(0),
            key_tag: 0,
            signer_name: Name::root(),
        };
        msg.add_answer(Record::from_rdata(
            name,
            60,
            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(sig_input, vec![]))),
        ));

        let result = filter_rebindable_records(&mut msg);

        assert!(result.all_useful_answers_stripped());
        assert_eq!(result.useful_answer_original, 1);
        assert_eq!(result.useful_answer_kept, 0);
        assert_eq!(msg.answers.len(), 1, "RRSIG may remain, but is not useful");
        assert!(!msg.metadata.authentic_data);
    }

    #[test]
    fn policy_allows_selected_range_while_blocking_others() {
        let policy = RebindingPolicy::from_raw(
            true,
            &["rfc1918_172", "rfc1918_192", "loopback"],
            &[] as &[&str],
        );
        let name = Name::from_str("internal.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A("100.64.1.5".parse().unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::AAAA(AAAA("::ffff:10.0.0.1".parse().unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A("192.168.1.1".parse().unwrap())),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "internal.example", &policy);
        assert_eq!(result.stripped_addresses, 1);
        assert_eq!(result.useful_answer_kept, 3);
        assert_eq!(result.summary_rule(), "192.168.1.1 (192.168.0.0/16)");
        assert_eq!(msg.answers.len(), 3);
    }

    #[test]
    fn policy_global_disable_passes_all_private_records() {
        let policy = RebindingPolicy::from_raw(
            false,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &[] as &[&str],
        );
        let name = Name::from_str("private.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "private.example", &policy);
        assert!(!result.changed());
        assert_eq!(msg.answers.len(), 1);
    }

    #[test]
    fn policy_domain_exceptions_match_exact_suffix_and_wildcard_only() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example", "*.plex.direct", "com"],
        );
        assert!(policy.is_domain_allowed("corp.example"));
        assert!(policy.is_domain_allowed("api.corp.example."));
        assert!(policy.is_domain_allowed("API.CORP.EXAMPLE"));
        assert!(!policy.is_domain_allowed("evilcorp.example"));

        assert!(policy.is_domain_allowed("nas.plex.direct"));
        assert!(policy.is_domain_allowed("a.b.plex.direct"));
        assert!(!policy.is_domain_allowed("plex.direct"));

        // Invalid bare public TLD was ignored fail-closed.
        assert!(!policy.is_domain_allowed("evil.com"));
        assert!(!policy.is_domain_allowed("com"));
    }

    #[test]
    fn summary_rule_formats_single_and_multiple_stripped_addresses() {
        let name = Name::from_str("multi.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            name.clone(),
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            name,
            60,
            RData::A(A("10.0.0.2".parse().unwrap())),
        ));

        let result = filter_rebindable_records(&mut msg);
        assert!(result.all_useful_answers_stripped());
        assert_eq!(result.summary_rule(), "10.0.0.1 (10.0.0.0/8) +1");
    }
}
