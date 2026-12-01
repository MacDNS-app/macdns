// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Resolver address parsing: which text is an IP address, which addresses can
//! answer a DNS query, and the resolver list a network advertises.
//!
//! User input and system configuration go through the same strict parser,
//! `std::net::IpAddr::from_str`, which the resolver also uses for forward
//! targets: IPv4 is exactly four decimal octets without leading zeros, IPv6
//! carries no `%scope`, and no NUL or surrounding text is ignored. Darwin's
//! `inet_pton`, which the App used before, accepted all three.
//!
//! A system resolver that configd scopes (`fe80::1%en0`) is therefore not an
//! address here and [`server_addresses`] skips it: the forwarder has no
//! interface to apply the scope to, so the address could not answer anyway.

use std::fmt;
use std::net::IpAddr;

/// Why an address can never answer a DNS query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnusableTargetKind {
    Unspecified,
    Broadcast,
    Multicast,
}

impl UnusableTargetKind {
    /// The exact word the resolver and the App report.
    pub const fn as_str(self) -> &'static str {
        match self {
            UnusableTargetKind::Unspecified => "unspecified",
            UnusableTargetKind::Broadcast => "broadcast",
            UnusableTargetKind::Multicast => "multicast",
        }
    }
}

impl fmt::Display for UnusableTargetKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Parses `value` as an IPv4 or IPv6 address, strictly (see the module docs).
pub fn parse_ip_address(value: &str) -> Option<IpAddr> {
    value.parse().ok()
}

/// Why `ip` can never answer a DNS query, or `None` when it can. Loopback and
/// host-owned addresses stay usable because a local resolver may legitimately
/// listen on port 53.
pub fn unusable_kind(ip: IpAddr) -> Option<UnusableTargetKind> {
    match ip {
        IpAddr::V4(v4) if v4.is_unspecified() => Some(UnusableTargetKind::Unspecified),
        IpAddr::V4(v4) if v4.is_broadcast() => Some(UnusableTargetKind::Broadcast),
        IpAddr::V4(v4) if v4.is_multicast() => Some(UnusableTargetKind::Multicast),
        IpAddr::V6(v6) if v6.is_unspecified() => Some(UnusableTargetKind::Unspecified),
        IpAddr::V6(v6) if v6.is_multicast() => Some(UnusableTargetKind::Multicast),
        _ => None,
    }
}

pub fn is_usable_forward_target(value: &str) -> bool {
    parse_ip_address(value).is_some_and(|ip| unusable_kind(ip).is_none())
}

/// IPv4 resolvers in a DHCP Option 6 payload: consecutive four-byte addresses,
/// a trailing partial address dropped, unusable addresses skipped, duplicates
/// removed keeping the first occurrence.
pub fn ipv4_addresses_from_dhcp_option6(option6: &[u8]) -> Vec<String> {
    let mut servers: Vec<String> = Vec::new();
    for [a, b, c, d] in option6.as_chunks::<4>().0 {
        let ip = format!("{a}.{b}.{c}.{d}");
        if is_usable_forward_target(&ip) && !servers.contains(&ip) {
            servers.push(ip);
        }
    }
    servers
}

/// Resolvers the network hands us, filtered down to addresses that can answer
/// a query: the usable `ServerAddresses` of the global DNS configuration in
/// order, then the DHCP Option 6 addresses not already listed. A scoped
/// link-local server is skipped like any other text that is not an address. A hotspot
/// advertising `0.0.0.0` or a multicast group as its DNS server would
/// otherwise black-hole every query until the forward timeout.
///
/// `global_servers` is `None` when the global configuration has no
/// `ServerAddresses` list of strings.
pub fn server_addresses(global_servers: Option<&[String]>, option6: Option<&[u8]>) -> Vec<String> {
    let mut servers: Vec<String> = Vec::new();
    for server in global_servers.unwrap_or_default() {
        if is_usable_forward_target(server) && !servers.contains(server) {
            servers.push(server.clone());
        }
    }
    if let Some(option6) = option6 {
        for server in ipv4_addresses_from_dhcp_option6(option6) {
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
    }
    servers
}

/// Returns `true` when `url` targets a loopback host (`127.0.0.1`, `::1`,
/// `localhost`, or `*.localhost`).
pub fn is_loopback_url(url: &str) -> bool {
    let Some((_, rest)) = url.split_once("://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(after_open) = hostport.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or("")
    };
    let trimmed = host.trim_end_matches('.');
    trimmed == "127.0.0.1"
        || trimmed == "::1"
        || trimmed.eq_ignore_ascii_case("localhost")
        || trimmed.to_ascii_lowercase().ends_with(".localhost")
}

#[cfg(test)]
mod tests;
