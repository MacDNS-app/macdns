// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use hickory_proto::op::Message;
use hickory_proto::rr::rdata::svcb::{SvcParamKey, SvcParamValue, SVCB};
use hickory_proto::rr::{RData, Record, RecordType};
pub use macdns_config::rebinding::{normalize_lookup_domain, RebindingDomainRule};
use std::collections::{HashMap, HashSet, VecDeque};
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
        let Some(normalized) = normalize_lookup_domain(domain) else {
            return false;
        };
        self.is_normalized_domain_allowed(&normalized)
    }

    fn is_normalized_domain_allowed(&self, normalized_ascii_lower: &str) -> bool {
        self.allowed_domains
            .iter()
            .any(|rule| rule.matches_normalized(normalized_ascii_lower))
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

/// Maximum wire TTL (in seconds) emitted to downstream stub resolvers (macOS
/// `mDNSResponder`) when a public answer carries private-space addresses or
/// hints permitted only because rebinding protection was relaxed (disabled,
/// range unchecked, or domain exception). Apple's `mDNSResponder` computes
/// `max(15, ttl + ttl/4 + 2)` for ordinary unicast lookups, so an 11-second
/// wire TTL yields the exact 15-second minimum (`11 + 2 + 2 = 15`).
pub const RELAXED_REBINDING_MAX_TTL_SECS: u32 = 11;

#[derive(Debug, Default, Clone, Eq, PartialEq)]
pub struct RebindingFilterResult {
    pub stripped_addresses: usize,
    pub stripped_answer_addresses: usize,
    pub useful_answer_original: usize,
    pub useful_answer_kept: usize,
    pub non_cname_answer_original: usize,
    pub non_cname_answer_kept: usize,
    pub first_stripped: Option<(IpAddr, RebindingRange)>,
    /// Normalized owner(s) distinct from the queried domain that must also be
    /// exempted for this blocked lookup to succeed (e.g. intermediate CNAME/HTTPS
    /// hops and the stripped record's owner, in chain order). Surfaced in
    /// `summary_rule()` as `via d1, d2`.
    pub required_extra_owners: Vec<String>,
    /// Set when any reachable CNAME/HTTPS/SVCB hop across Answer or Additional
    /// has an unlisted owner pointing into `policy.allowed_domains`, which
    /// would allow macOS `mDNSResponder` to cache that alias and bypass
    /// rebinding protection for the unlisted name. Stores `(unlisted_owner,
    /// exempt_target)`.
    pub crossed_exception_hop: Option<(String, String)>,
    /// Number of surviving private-space addresses/hints that
    /// `RebindingPolicy::strict_all()` would have blocked, permitted only by
    /// relaxed user settings.
    pub permitted_private_addresses: usize,
    /// True when the reply depends on relaxed rebinding settings (either a
    /// surviving private address/hint or an allowed alias hop targeting an
    /// exempted domain), so its wire and cache TTLs are capped to
    /// [`RELAXED_REBINDING_MAX_TTL_SECS`].
    pub requires_relaxed_ttl_cap: bool,
}

impl RebindingFilterResult {
    pub fn changed(&self) -> bool {
        self.stripped_addresses > 0 || self.crossed_exception_hop.is_some()
    }

    pub fn crossed_exception_boundary(&self) -> bool {
        self.crossed_exception_hop.is_some()
    }

    pub fn all_useful_answers_stripped(&self) -> bool {
        self.stripped_addresses > 0
            && self.useful_answer_original > 0
            && self.useful_answer_kept == 0
    }

    /// True when the answer section lost at least one private address and no
    /// non-CNAME terminal answer survived (for example a CNAME chain whose
    /// terminal A/AAAA records were all stripped).
    pub fn all_terminal_answers_stripped(&self) -> bool {
        self.stripped_answer_addresses > 0
            && self.non_cname_answer_original > 0
            && self.non_cname_answer_kept == 0
    }

    /// True when the answer must be replaced with NODATA and must not be cached:
    /// every useful or terminal answer record was stripped, or an unallowed
    /// QNAME attempted to alias into an exempted domain.
    pub fn blocked_all_answers(&self) -> bool {
        self.all_useful_answers_stripped()
            || self.all_terminal_answers_stripped()
            || self.crossed_exception_boundary()
    }

    /// Short description stored in lookup history `block_rule`, e.g.
    /// `"10.0.0.1 (10.0.0.0/8)"`, `"10.0.0.1 (10.0.0.0/8) +2"`,
    /// `"10.0.0.6 (10.0.0.0/8) via elb.cloud.invalid"`, or
    /// `"CNAME -> nas.corp.example via hop.other.example"`.
    pub fn summary_rule(&self) -> String {
        match self.first_stripped {
            Some((ip, range)) => {
                let mut base = if self.stripped_addresses > 1 {
                    format!("{ip} ({}) +{}", range.label(), self.stripped_addresses - 1)
                } else {
                    format!("{ip} ({})", range.label())
                };
                if !self.required_extra_owners.is_empty() {
                    base.push_str(" via ");
                    base.push_str(&self.required_extra_owners.join(", "));
                }
                base
            }
            None => match &self.crossed_exception_hop {
                Some((_, target)) => {
                    if self.required_extra_owners.is_empty() {
                        format!("CNAME -> {target}")
                    } else {
                        format!(
                            "CNAME -> {target} via {}",
                            self.required_extra_owners.join(", ")
                        )
                    }
                }
                None => "private-address".to_owned(),
            },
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
///
/// Domain exemptions require BOTH the queried name (`domain`) and the record's
/// own owner name to match an enabled exception rule. Requiring the queried
/// name prevents an unlisted QNAME from riding an exempted target, and
/// requiring the record owner prevents an exempted alias from emitting a
/// private RRset under an unlisted target name into the macOS cache.
pub fn filter_rebindable_records_with_policy(
    msg: &mut Message,
    domain: &str,
    policy: &RebindingPolicy,
) -> RebindingFilterResult {
    let mut result = RebindingFilterResult::default();
    let normalized_qname = normalize_lookup_domain(domain);
    let mut exempt_alias_hop = false;
    if policy.enabled && !policy.blocked_ranges.is_empty() {
        let qname_allowed = normalized_qname
            .as_deref()
            .is_some_and(|root| policy.is_normalized_domain_allowed(root));
        let mut first_stripped_owner: Option<String> = None;
        filter_section(
            &mut msg.answers,
            true,
            policy,
            qname_allowed,
            &mut first_stripped_owner,
            &mut result,
        );
        filter_section(
            &mut msg.authorities,
            false,
            policy,
            qname_allowed,
            &mut first_stripped_owner,
            &mut result,
        );
        filter_section(
            &mut msg.additionals,
            false,
            policy,
            qname_allowed,
            &mut first_stripped_owner,
            &mut result,
        );
        let analysis = analyze_alias_graph(msg, normalized_qname.as_deref(), policy);
        exempt_alias_hop = analysis.has_exempt_target_hop;
        if let Some((owner, target, path_intermediates)) = analysis.crossing_hop {
            for hop_owner in path_intermediates {
                push_unique_extra_owner(
                    &mut result.required_extra_owners,
                    normalized_qname.as_deref(),
                    hop_owner,
                );
            }
            if let Some(stripped_owner) = first_stripped_owner.take() {
                push_unique_extra_owner(
                    &mut result.required_extra_owners,
                    normalized_qname.as_deref(),
                    stripped_owner,
                );
            }
            result.crossed_exception_hop = Some((owner, target));
            msg.answers.clear();
            msg.additionals.clear();
        } else if let Some(stripped_owner) = first_stripped_owner {
            for hop_owner in analysis.path_to(&stripped_owner) {
                push_unique_extra_owner(
                    &mut result.required_extra_owners,
                    normalized_qname.as_deref(),
                    hop_owner,
                );
            }
            push_unique_extra_owner(
                &mut result.required_extra_owners,
                normalized_qname.as_deref(),
                stripped_owner,
            );
        }
    }
    let permitted_private: usize = msg
        .answers
        .iter()
        .chain(msg.authorities.iter())
        .chain(msg.additionals.iter())
        .map(count_strict_rebindable_addresses)
        .sum();
    result.permitted_private_addresses = permitted_private;
    result.requires_relaxed_ttl_cap = permitted_private > 0 || exempt_alias_hop;
    if result.requires_relaxed_ttl_cap {
        crate::cache::cap_message_ttls(msg, RELAXED_REBINDING_MAX_TTL_SECS);
    }
    if result.changed() {
        msg.metadata.authentic_data = false;
    }
    result
}

fn push_unique_extra_owner(out: &mut Vec<String>, queried: Option<&str>, owner: String) {
    let Some(queried) = queried else {
        return;
    };
    if queried == owner.as_str() {
        return;
    }
    if !out.iter().any(|existing| existing == &owner) {
        out.push(owner);
    }
}

struct AliasGraphAnalysis {
    /// First reachable CNAME/HTTPS/SVCB hop where `!allowed(owner) &&
    /// allowed(target)`, together with all unlisted intermediate owners along
    /// the path from `root` to `owner` (inclusive).
    crossing_hop: Option<(String, String, Vec<String>)>,
    /// True when any reachable alias hop targets a domain covered by
    /// `policy.allowed_domains` (so revoking an alias exception stays bounded
    /// by `RELAXED_REBINDING_MAX_TTL_SECS` even when the packet carries no IP).
    has_exempt_target_hop: bool,
    parents: HashMap<String, Option<String>>,
}

impl AliasGraphAnalysis {
    fn path_to(&self, node: &str) -> Vec<String> {
        let mut chain = Vec::new();
        let mut cursor = Some(node.to_owned());
        let mut seen = HashSet::new();
        while let Some(name) = cursor {
            if !seen.insert(name.clone()) {
                break;
            }
            chain.push(name.clone());
            cursor = self.parents.get(&name).and_then(|p| p.clone());
        }
        chain.reverse();
        chain
    }
}

/// Walks reachable CNAME and non-root HTTPS/SVCB hops across Answer and
/// Additional (RFC 9460 §4.2) starting from `queried_domain`. Detects:
/// 1. Any hop from an unlisted owner into `policy.allowed_domains` (even when
///    the original question is exempt, preventing `mDNSResponder` from caching
///    an unlisted alias into an exception).
/// 2. Whether any reachable alias targets an exempted domain (requiring the
///    relaxed 11-second wire TTL cap even on alias-only replies).
/// 3. The parent chain for recording intermediate owners in `summary_rule()`.
fn analyze_alias_graph(
    msg: &Message,
    queried_domain: Option<&str>,
    policy: &RebindingPolicy,
) -> AliasGraphAnalysis {
    let mut parents: HashMap<String, Option<String>> = HashMap::new();
    let Some(root) = queried_domain else {
        return AliasGraphAnalysis {
            crossing_hop: None,
            has_exempt_target_hop: false,
            parents,
        };
    };
    parents.insert(root.to_owned(), None);
    let mut queue = VecDeque::new();
    queue.push_back(root.to_owned());

    let mut crossing_hop: Option<(String, String, Vec<String>)> = None;
    let mut has_exempt_target_hop = false;
    let has_exceptions = !policy.allowed_domains.is_empty();

    while let Some(current) = queue.pop_front() {
        for rec in msg.answers.iter().chain(msg.additionals.iter()) {
            let target_name = match &rec.data {
                RData::CNAME(cname) => Some(&cname.0),
                RData::HTTPS(https) if !https.0.target_name.is_root() => Some(&https.0.target_name),
                RData::SVCB(svcb) if !svcb.target_name.is_root() => Some(&svcb.target_name),
                _ => None,
            };
            let Some(target_name) = target_name else {
                continue;
            };
            let Some(rec_owner) = normalize_lookup_domain(&rec.name.to_ascii()) else {
                continue;
            };
            if rec_owner != current {
                continue;
            }
            let Some(target) = normalize_lookup_domain(&target_name.to_ascii()) else {
                continue;
            };
            if has_exceptions && policy.is_normalized_domain_allowed(&target) {
                has_exempt_target_hop = true;
                if crossing_hop.is_none() && !policy.is_normalized_domain_allowed(&rec_owner) {
                    let temp = AliasGraphAnalysis {
                        crossing_hop: None,
                        has_exempt_target_hop,
                        parents: parents.clone(),
                    };
                    let unlisted_path: Vec<String> = temp
                        .path_to(&rec_owner)
                        .into_iter()
                        .filter(|name| !policy.is_normalized_domain_allowed(name))
                        .collect();
                    crossing_hop = Some((rec_owner.clone(), target.clone(), unlisted_path));
                }
            }
            if !parents.contains_key(&target) {
                parents.insert(target.clone(), Some(rec_owner));
                queue.push_back(target);
            }
        }
    }

    AliasGraphAnalysis {
        crossing_hop,
        has_exempt_target_hop,
        parents,
    }
}

fn count_strict_rebindable_addresses(rec: &Record) -> usize {
    match &rec.data {
        RData::A(a) => usize::from(ip_is_rebindable(&IpAddr::V4(a.0))),
        RData::AAAA(aaaa) => usize::from(ip_is_rebindable(&IpAddr::V6(aaaa.0))),
        RData::HTTPS(https) => count_strict_rebindable_svcb(&https.0),
        RData::SVCB(svcb) => count_strict_rebindable_svcb(svcb),
        _ => 0,
    }
}

fn count_strict_rebindable_svcb(svcb: &SVCB) -> usize {
    let mut count = 0usize;
    for (_, value) in &svcb.svc_params {
        match value {
            SvcParamValue::Ipv4Hint(hint) => {
                count += hint
                    .0
                    .iter()
                    .filter(|a| ip_is_rebindable(&IpAddr::V4(a.0)))
                    .count();
            }
            SvcParamValue::Ipv6Hint(hint) => {
                count += hint
                    .0
                    .iter()
                    .filter(|aaaa| ip_is_rebindable(&IpAddr::V6(aaaa.0)))
                    .count();
            }
            _ => {}
        }
    }
    count
}

/// Exemption requires both the queried name and the record's own owner name to
/// match an enabled exception rule.
fn record_is_exempt(rec: &Record, policy: &RebindingPolicy, qname_allowed: bool) -> bool {
    if !qname_allowed {
        return false;
    }
    normalize_lookup_domain(&rec.name.to_ascii())
        .is_some_and(|owner| policy.is_normalized_domain_allowed(&owner))
}

fn filter_section(
    records: &mut Vec<Record>,
    is_answer_section: bool,
    policy: &RebindingPolicy,
    qname_allowed: bool,
    first_stripped_owner: &mut Option<String>,
    result: &mut RebindingFilterResult,
) {
    let original = std::mem::take(records);
    for mut rec in original {
        let useful_answer = is_answer_section && is_useful_answer_record(&rec);
        let non_cname_answer = useful_answer && rec.record_type() != RecordType::CNAME;
        if useful_answer {
            result.useful_answer_original += 1;
        }
        if non_cname_answer {
            result.non_cname_answer_original += 1;
        }
        if !record_is_exempt(&rec, policy, qname_allowed) {
            match filter_record(&mut rec, policy) {
                RebindVerdict::Keep => {}
                RebindVerdict::Rewritten { stripped, first } => {
                    result.stripped_addresses += stripped;
                    if is_answer_section {
                        result.stripped_answer_addresses += stripped;
                    }
                    if result.first_stripped.is_none() {
                        result.first_stripped = first;
                        *first_stripped_owner = normalize_lookup_domain(&rec.name.to_ascii());
                    }
                }
                RebindVerdict::Drop { stripped, first } => {
                    result.stripped_addresses += stripped;
                    if is_answer_section {
                        result.stripped_answer_addresses += stripped;
                    }
                    if result.first_stripped.is_none() {
                        result.first_stripped = first;
                        *first_stripped_owner = normalize_lookup_domain(&rec.name.to_ascii());
                    }
                    continue;
                }
            }
        }
        if useful_answer {
            result.useful_answer_kept += 1;
        }
        if non_cname_answer {
            result.non_cname_answer_kept += 1;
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

    #[test]
    fn domain_exception_requires_both_qname_and_owner_and_filters_unlisted_targets() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example"],
        );
        let qname = Name::from_str("app.corp.example.").unwrap();
        let allowed_target = Name::from_str("backend.corp.example.").unwrap();
        let unlisted_target = Name::from_str("elb.cloud.invalid.").unwrap();
        let unrelated_ans = Name::from_str("sneaky.other.example.").unwrap();
        let unrelated_add = Name::from_str("router.evil.example.").unwrap();

        // Both QNAME and record owner match `corp.example`: survives, while unrelated owners strip.
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            qname.clone(),
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(allowed_target.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            allowed_target,
            60,
            RData::A(A("10.0.0.5".parse().unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            unrelated_ans,
            60,
            RData::A(A("192.168.1.1".parse().unwrap())),
        ));
        msg.add_additional(Record::from_rdata(
            unrelated_add,
            60,
            RData::A(A("192.168.1.2".parse().unwrap())),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "app.corp.example", &policy);
        assert_eq!(result.stripped_addresses, 2);
        assert_eq!(msg.answers.len(), 2);
        assert!(msg.additionals.is_empty());
        assert!(!result.all_terminal_answers_stripped());

        // An exempted alias pointing to an UNLISTED target must NOT emit a private
        // A record under the unlisted target name (mDNSResponder would cache it for
        // direct lookups of the unlisted target).
        let mut cross_target_msg = Message::query();
        cross_target_msg.add_answer(Record::from_rdata(
            qname,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(unlisted_target.clone())),
        ));
        cross_target_msg.add_answer(Record::from_rdata(
            unlisted_target,
            60,
            RData::A(A("10.0.0.6".parse().unwrap())),
        ));
        let cross_result = filter_rebindable_records_with_policy(
            &mut cross_target_msg,
            "app.corp.example",
            &policy,
        );
        assert!(cross_result.all_terminal_answers_stripped());
        assert!(cross_result.blocked_all_answers());
        assert_eq!(cross_result.stripped_addresses, 1);
    }

    #[test]
    fn cname_plus_blocked_terminal_address_marks_all_terminal_answers_stripped_and_keeps_cname() {
        let alias = Name::from_str("alias.example.").unwrap();
        let target = Name::from_str("private.target.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            alias,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(target.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            target,
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));

        let result = filter_rebindable_records_with_policy(
            &mut msg,
            "alias.example",
            &RebindingPolicy::strict_all(),
        );
        assert!(!result.all_useful_answers_stripped());
        assert!(result.all_terminal_answers_stripped());
        assert_eq!(
            result.summary_rule(),
            "10.0.0.1 (10.0.0.0/8) via private.target.example"
        );
        assert_eq!(msg.answers.len(), 1);
        assert_eq!(msg.answers[0].record_type(), RecordType::CNAME);
    }

    #[test]
    fn unallowed_qname_cannot_bypass_rebinding_via_cname_to_allowed_domain() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example"],
        );
        let evil = Name::from_str("evil.example.").unwrap();
        let allowed_target = Name::from_str("nas.corp.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            evil,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(allowed_target.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            allowed_target,
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "evil.example", &policy);
        assert!(result.all_terminal_answers_stripped());
        assert!(result.crossed_exception_boundary());
        assert!(result.blocked_all_answers());
        assert_eq!(result.stripped_addresses, 1);
        assert_eq!(
            result.summary_rule(),
            "10.0.0.1 (10.0.0.0/8) via nas.corp.example"
        );
        // The CNAME must NOT survive on the wire, or mDNSResponder would re-query nas.corp.example.
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn unallowed_cname_to_allowed_domain_without_terminal_a_is_suppressed() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example"],
        );
        let evil = Name::from_str("evil.example.").unwrap();
        let hop = Name::from_str("hop.other.example.").unwrap();
        let allowed_target = Name::from_str("nas.corp.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            evil,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(hop.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            hop,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(allowed_target)),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "evil.example", &policy);
        assert!(result.changed());
        assert!(result.crossed_exception_boundary());
        assert!(result.blocked_all_answers());
        assert_eq!(
            result.summary_rule(),
            "CNAME -> nas.corp.example via hop.other.example"
        );
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn unallowed_https_alias_mode_to_allowed_domain_is_suppressed() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example"],
        );
        let evil = Name::from_str("evil.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            evil,
            60,
            RData::HTTPS(hickory_proto::rr::rdata::HTTPS(SVCB::new(
                0,
                Name::from_str("nas.corp.example.").unwrap(),
                vec![],
            ))),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "evil.example", &policy);
        assert!(result.crossed_exception_boundary());
        assert!(result.blocked_all_answers());
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn unallowed_https_additional_continuation_to_allowed_domain_is_suppressed() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example"],
        );
        let evil = Name::from_str("evil.example.").unwrap();
        let hop = Name::from_str("hop.other.example.").unwrap();
        let mut msg = Message::query();
        // RFC 9460 §4.2: Answer points to hop.other.example, Additional continues
        // the chain into the exempted domain nas.corp.example.
        msg.add_answer(Record::from_rdata(
            evil,
            60,
            RData::HTTPS(hickory_proto::rr::rdata::HTTPS(SVCB::new(
                1,
                hop.clone(),
                vec![],
            ))),
        ));
        msg.add_additional(Record::from_rdata(
            hop,
            60,
            RData::HTTPS(hickory_proto::rr::rdata::HTTPS(SVCB::new(
                0,
                Name::from_str("nas.corp.example.").unwrap(),
                vec![],
            ))),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "evil.example", &policy);
        assert!(result.crossed_exception_boundary());
        assert!(result.blocked_all_answers());
        assert_eq!(
            result.summary_rule(),
            "CNAME -> nas.corp.example via hop.other.example"
        );
        assert!(msg.answers.is_empty());
        assert!(msg.additionals.is_empty());
    }

    #[test]
    fn exempt_query_with_intermediate_unlisted_alias_into_exception_is_suppressed() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example"],
        );
        let qname = Name::from_str("app.corp.example.").unwrap();
        let unlisted = Name::from_str("unlisted.other.example.").unwrap();
        let exempt_target = Name::from_str("nas.corp.example.").unwrap();
        let mut msg = Message::query();
        // Exempt QNAME -> unlisted intermediate -> exempt target -> private IP.
        // Returning this would let mDNSResponder cache `unlisted.other.example -> nas.corp.example`.
        msg.add_answer(Record::from_rdata(
            qname,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(unlisted.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            unlisted,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(exempt_target.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            exempt_target,
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));

        let result = filter_rebindable_records_with_policy(&mut msg, "app.corp.example", &policy);
        assert!(result.crossed_exception_boundary());
        assert!(result.blocked_all_answers());
        assert_eq!(
            result.summary_rule(),
            "CNAME -> nas.corp.example via unlisted.other.example"
        );
        assert!(msg.answers.is_empty());
    }

    #[test]
    fn relaxed_rebinding_caps_downstream_ttl_for_permitted_private_answers_only() {
        use hickory_proto::rr::rdata::svcb::IpHint;

        // Apple mDNSResponder computes max(15, ttl + ttl/4 + 2) for ordinary unicast answers.
        assert_eq!(RELAXED_REBINDING_MAX_TTL_SECS, 11);
        assert_eq!(
            RELAXED_REBINDING_MAX_TTL_SECS + RELAXED_REBINDING_MAX_TTL_SECS / 4 + 2,
            15
        );
        let empty_domains: &[&str] = &[];
        let policies = [
            // 1. Global disable
            RebindingPolicy::from_raw(
                false,
                &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
                empty_domains,
            ),
            // 2. Unchecked range (rfc1918_10 omitted)
            RebindingPolicy::from_raw(
                true,
                &["rfc1918_172", "rfc1918_192", "loopback"],
                empty_domains,
            ),
            // 3. Domain exception
            RebindingPolicy::from_raw(
                true,
                &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
                &["corp.example"],
            ),
        ];

        for policy in &policies {
            // Permitted private A record gets TTL capped to RELAXED_REBINDING_MAX_TTL_SECS (15 s).
            let name = Name::from_str("nas.corp.example.").unwrap();
            let mut private_msg = Message::query();
            private_msg.add_answer(Record::from_rdata(
                name.clone(),
                3600,
                RData::A(A("10.0.0.1".parse().unwrap())),
            ));
            let res =
                filter_rebindable_records_with_policy(&mut private_msg, "nas.corp.example", policy);
            assert!(!res.changed());
            assert_eq!(res.permitted_private_addresses, 1);
            assert_eq!(private_msg.answers[0].ttl, RELAXED_REBINDING_MAX_TTL_SECS);

            // Permitted private HTTPS ipv4hint also gets TTL capped.
            let mut https_msg = Message::query();
            https_msg.add_answer(Record::from_rdata(
                name.clone(),
                3600,
                RData::HTTPS(hickory_proto::rr::rdata::HTTPS(SVCB::new(
                    1,
                    Name::root(),
                    vec![(
                        SvcParamKey::Ipv4Hint,
                        SvcParamValue::Ipv4Hint(IpHint(vec![A("10.0.0.1".parse().unwrap())])),
                    )],
                ))),
            ));
            let https_res =
                filter_rebindable_records_with_policy(&mut https_msg, "nas.corp.example", policy);
            assert!(!https_res.changed());
            assert_eq!(https_res.permitted_private_addresses, 1);
            assert_eq!(https_msg.answers[0].ttl, RELAXED_REBINDING_MAX_TTL_SECS);

            // Purely public answers keep their full upstream TTL untouched.
            let mut public_msg = Message::query();
            public_msg.add_answer(Record::from_rdata(
                name,
                3600,
                RData::A(A("93.184.216.34".parse().unwrap())),
            ));
            let pub_res =
                filter_rebindable_records_with_policy(&mut public_msg, "nas.corp.example", policy);
            assert!(!pub_res.changed());
            assert_eq!(pub_res.permitted_private_addresses, 0);
            assert_eq!(public_msg.answers[0].ttl, 3600);
        }
    }

    #[test]
    fn exempt_alias_without_private_address_still_caps_wire_ttl_to_11s() {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["alias.example", "corp.example"],
        );
        let alias = Name::from_str("alias.example.").unwrap();
        let target = Name::from_str("nas.corp.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            alias,
            3600,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(target)),
        ));

        let res = filter_rebindable_records_with_policy(&mut msg, "alias.example", &policy);
        assert!(!res.changed());
        assert_eq!(res.permitted_private_addresses, 0);
        assert!(res.requires_relaxed_ttl_cap);
        assert_eq!(msg.answers[0].ttl, RELAXED_REBINDING_MAX_TTL_SECS);
    }

    #[test]
    fn multi_hop_alias_into_exempt_target_with_stripped_private_ip_preserves_intermediate_owner_in_rule(
    ) {
        let policy = RebindingPolicy::from_raw(
            true,
            &macdns_config::policy_metadata::REBINDING_RANGE_IDS,
            &["corp.example"],
        );
        let evil = Name::from_str("evil.example.").unwrap();
        let hop = Name::from_str("hop.other.example.").unwrap();
        let exempt_target = Name::from_str("nas.corp.example.").unwrap();
        let mut msg = Message::query();
        msg.add_answer(Record::from_rdata(
            evil,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(hop.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            hop,
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(exempt_target.clone())),
        ));
        msg.add_answer(Record::from_rdata(
            exempt_target,
            60,
            RData::A(A("10.0.0.1".parse().unwrap())),
        ));

        let res = filter_rebindable_records_with_policy(&mut msg, "evil.example", &policy);
        assert!(res.crossed_exception_boundary());
        assert!(res.blocked_all_answers());
        assert_eq!(
            res.summary_rule(),
            "10.0.0.1 (10.0.0.0/8) via hop.other.example, nas.corp.example"
        );
        assert!(msg.answers.is_empty());
    }
}
