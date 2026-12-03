// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! Interpretation of the `SCDynamicStore` values the platform shell copies.
//!
//! The shell answers `copy_network_values` with the raw dictionaries stored
//! under the keys it is asked for and decides nothing. Everything the engine
//! needs from them (reachability, the network identity that binds a captive
//! approval, DHCP DNS servers, search-domain routes and the network profile
//! for DNS64) is derived here.
//!
//! Inside a dictionary a field of an unexpected type counts as absent, the way
//! configd values were always read. Only the reply envelope is a host
//! contract, checked where the reply is parsed.

use crate::traits::{EphemeralRoute, NetworkProfileSnapshot};
use macdns_config::{address, base64};
use serde_json::{Map, Value};
use std::collections::HashMap;

pub const GLOBAL_IPV4_KEY: &str = "State:/Network/Global/IPv4";
pub const GLOBAL_IPV6_KEY: &str = "State:/Network/Global/IPv6";
pub const GLOBAL_DNS_KEY: &str = "State:/Network/Global/DNS";

/// Mirrors `MAX_RESOLVERS` in `macdns-resolver/src/network_profile.rs`, which
/// refuses a longer list outright.
pub const MAX_PROFILE_RESOLVERS: usize = 8;

/// Field that tags a `CFData` value in the JSON form of a dictionary:
/// `{"$data": "<standard base64>"}`.
pub const DATA_TAG: &str = "$data";

/// `State:/Network/Service/<service_id>/<entity>`.
pub fn service_key(service_id: &str, entity: &str) -> String {
    format!("State:/Network/Service/{service_id}/{entity}")
}

/// The JSON form of one `SCDynamicStore` dictionary.
pub type NetworkDictionary = Map<String, Value>;

/// Dictionaries copied in one host call, by key. A key the store does not
/// hold is absent.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct NetworkValues {
    values: HashMap<String, NetworkDictionary>,
}

impl NetworkValues {
    pub fn insert(&mut self, key: impl Into<String>, dictionary: NetworkDictionary) {
        self.values.insert(key.into(), dictionary);
    }

    pub fn get(&self, key: &str) -> Option<&NetworkDictionary> {
        self.values.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&String, &NetworkDictionary)> {
        self.values.iter()
    }
}

/// Copies the dictionaries under `keys` (the host's `copy_network_values`).
pub type CopyNetworkValues<'a> = dyn Fn(&[String]) -> NetworkValues + 'a;

fn string_field<'a>(dictionary: Option<&'a NetworkDictionary>, field: &str) -> Option<&'a str> {
    dictionary?.get(field)?.as_str()
}

/// The list only when every element is a string, like a `[String]` cast.
fn string_array_field(dictionary: Option<&NetworkDictionary>, field: &str) -> Option<Vec<String>> {
    dictionary?
        .get(field)?
        .as_array()?
        .iter()
        .map(|item| item.as_str().map(str::to_owned))
        .collect()
}

fn data_field(dictionary: Option<&NetworkDictionary>, field: &str) -> Option<Vec<u8>> {
    let encoded = dictionary?
        .get(field)?
        .as_object()?
        .get(DATA_TAG)?
        .as_str()?;
    let decoded = base64::decode(encoded);
    if decoded.is_none() {
        log::error!("network value {field} carries {DATA_TAG} that is not standard base64");
    }
    decoded
}

/// Usable resolvers of the global DNS configuration, and of a DHCP Option 6
/// payload when one is given.
fn server_addresses(global_dns: Option<&NetworkDictionary>, option6: Option<&[u8]>) -> Vec<String> {
    let global = string_array_field(global_dns, "ServerAddresses");
    address::server_addresses(global.as_deref(), option6)
}

/// Reachability from both global address families.
///
/// Connected means either family has a primary interface, so an IPv6-only
/// network is connected. The service and interface of each family are kept so
/// a replaced primary interface differs from an unchanged connection.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NetworkReachability {
    pub ipv4_interface: Option<String>,
    pub ipv4_service: Option<String>,
    pub ipv6_interface: Option<String>,
    pub ipv6_service: Option<String>,
}

impl NetworkReachability {
    pub fn from_globals(
        ipv4: Option<&NetworkDictionary>,
        ipv6: Option<&NetworkDictionary>,
    ) -> Self {
        let field = |dictionary, name| string_field(dictionary, name).map(str::to_owned);
        Self {
            ipv4_interface: field(ipv4, "PrimaryInterface"),
            ipv4_service: field(ipv4, "PrimaryService"),
            ipv6_interface: field(ipv6, "PrimaryInterface"),
            ipv6_service: field(ipv6, "PrimaryService"),
        }
    }

    pub fn is_connected(&self) -> bool {
        self.ipv4_interface.is_some() || self.ipv6_interface.is_some()
    }
}

/// Identity of the attached network, `None` while disconnected.
///
/// It binds a captive-portal approval to the network it was granted on. The
/// primary service and interface alone do not tell two Wi-Fi networks joined
/// through the same service on `en0` apart, so the router and the resolver set
/// the network handed out are part of it. A network's operator can copy every
/// one of these values: this is a cross-network guard, not authentication.
pub fn network_identity(
    reachability: &NetworkReachability,
    primary_ipv4_service: Option<&NetworkDictionary>,
    global_dns: Option<&NetworkDictionary>,
) -> Option<String> {
    if !reachability.is_connected() {
        return None;
    }
    // Sorted because the order a network hands its resolvers out is not
    // stable. Reading a reordered set as another network would revoke a live
    // approval in the middle of a portal sign-in.
    let mut resolvers = server_addresses(global_dns, None);
    resolvers.sort();
    let parts = [
        reachability.ipv4_service.as_deref().unwrap_or_default(),
        reachability.ipv4_interface.as_deref().unwrap_or_default(),
        reachability.ipv6_service.as_deref().unwrap_or_default(),
        reachability.ipv6_interface.as_deref().unwrap_or_default(),
        string_field(primary_ipv4_service, "Router").unwrap_or_default(),
        &resolvers.join(","),
    ];
    Some(parts.join("|"))
}

/// Forward routes for the search domains the attached network handed out,
/// each to the network's first resolver.
///
/// Never persisted, so `state.json` stays the only source of user
/// configuration. The resolver owns the private-use suffix guard that decides
/// which domain may claim a route, so this unauthenticated DHCP input has one
/// enforcement point.
pub fn search_domain_routes(
    search_domains: &[String],
    resolvers: &[String],
) -> Vec<EphemeralRoute> {
    let Some(forward_ip) = resolvers.first() else {
        return Vec::new();
    };
    let mut seen: Vec<String> = Vec::new();
    let mut routes = Vec::new();
    for candidate in search_domains {
        let domain = candidate
            .trim_matches(char::is_whitespace)
            .to_lowercase()
            .trim_matches('.')
            .to_owned();
        if domain.is_empty() || seen.contains(&domain) {
            continue;
        }
        seen.push(domain.clone());
        routes.push(EphemeralRoute {
            domain,
            servers: vec![forward_ip.clone()],
        });
    }
    routes
}

/// Facts about the attached network the resolver turns into its network
/// profile (address families and NAT64, see `network_profile.rs`).
///
/// `primary_service_dns` holds the primary service's own resolvers. Not
/// `Global/DNS`, which a VPN or Tailscale replaces: NAT64 discovery must ask
/// the network the traffic actually leaves through.
pub fn network_profile(
    global_ipv4: Option<&NetworkDictionary>,
    global_ipv6: Option<&NetworkDictionary>,
    primary_service_dns: Option<&NetworkDictionary>,
    interface_index: &dyn Fn(&str) -> u32,
) -> NetworkProfileSnapshot {
    let interface = string_field(global_ipv4, "PrimaryInterface")
        .or_else(|| string_field(global_ipv6, "PrimaryInterface"))
        .unwrap_or_default();
    let mut dns_servers: Vec<String> = Vec::new();
    for raw in string_array_field(primary_service_dns, "ServerAddresses").unwrap_or_default() {
        // configd may scope a link-local server as `fe80::1%en0`. The resolver
        // applies the scope itself from `interface_index`.
        let unscoped = raw.split('%').next().unwrap_or_default();
        if !address::is_usable_forward_target(unscoped)
            || dns_servers.iter().any(|known| known == unscoped)
        {
            continue;
        }
        dns_servers.push(unscoped.to_owned());
        if dns_servers.len() == MAX_PROFILE_RESOLVERS {
            break;
        }
    }
    NetworkProfileSnapshot {
        primary_interface: (!interface.is_empty()).then(|| interface.to_owned()),
        interface_index: if interface.is_empty() {
            0
        } else {
            interface_index(interface)
        },
        dns_servers,
        has_ipv4: global_ipv4.is_some_and(|dictionary| dictionary.contains_key("Router")),
        has_ipv6: global_ipv6.is_some_and(|dictionary| dictionary.contains_key("Router")),
    }
}

/// Resolvers from `Global/DNS` followed by the primary IPv4 service's DHCP
/// Option 6.
pub fn dhcp_dns_servers(
    global_dns: Option<&NetworkDictionary>,
    primary_service_dhcp: Option<&NetworkDictionary>,
) -> Vec<String> {
    let option6 = data_field(primary_service_dhcp, "Option_6");
    server_addresses(global_dns, option6.as_deref())
}

/// Whether a change to `changed_keys` can move reachability, DNS or routes.
pub fn is_relevant_change(changed_keys: &[String]) -> bool {
    changed_keys
        .iter()
        .any(|key| key.contains("IPv4") || key.contains("IPv6") || key.contains("DNS"))
}

/// A debounced configuration change waiting to be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingConfigChange {
    token: u64,
    pub generation: u64,
    /// Connectivity when the change was seen, which is what gets delivered.
    pub is_connected: bool,
}

/// What one relevant configuration change asks the engine to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkChangeEffects {
    /// The new connectivity, when it flipped.
    pub status_changed: Option<bool>,
    /// Deliver after the debounce delay, while still current.
    pub config_change: PendingConfigChange,
}

/// Reachability bookkeeping between `SCDynamicStore` change notifications.
///
/// The shell forwards each batch of changed keys tagged with the lifecycle
/// generation the monitor was started for. A batch from another generation
/// or without an address or DNS key is dropped before anything is read. Every
/// accepted batch retires the pending configuration change, so only the last
/// one of a burst is delivered.
#[derive(Debug, Default)]
pub struct NetworkChangeMonitor {
    generation: Option<u64>,
    reachability: NetworkReachability,
    token: u64,
}

impl NetworkChangeMonitor {
    /// Binds the monitor to `generation`. A monitor that was stopped reads
    /// reachability. A running one keeps it and only rebinds.
    pub fn start(&mut self, generation: u64, read: impl FnOnce() -> NetworkReachability) {
        self.token = self.token.wrapping_add(1);
        if self.generation.is_none() {
            self.reachability = read();
        }
        self.generation = Some(generation);
    }

    pub fn stop(&mut self) {
        self.token = self.token.wrapping_add(1);
        self.generation = None;
        self.reachability = NetworkReachability::default();
    }

    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    pub fn is_connected(&self) -> bool {
        self.generation.is_some() && self.reachability.is_connected()
    }

    pub fn keys_changed(
        &mut self,
        changed_keys: &[String],
        generation: u64,
        read: impl FnOnce() -> NetworkReachability,
    ) -> Option<NetworkChangeEffects> {
        if self.generation != Some(generation) || !is_relevant_change(changed_keys) {
            return None;
        }
        let previous = std::mem::replace(&mut self.reachability, read());
        let is_connected = self.reachability.is_connected();
        self.token = self.token.wrapping_add(1);
        Some(NetworkChangeEffects {
            status_changed: (previous.is_connected() != is_connected).then_some(is_connected),
            config_change: PendingConfigChange {
                token: self.token,
                generation,
                is_connected,
            },
        })
    }

    /// True while no later change, restart or stop has retired `pending`.
    pub fn config_change_is_current(&self, pending: &PendingConfigChange) -> bool {
        self.generation == Some(pending.generation) && self.token == pending.token
    }
}

fn keys(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

pub fn read_reachability(copy: &CopyNetworkValues<'_>) -> NetworkReachability {
    let globals = copy(&keys(&[GLOBAL_IPV4_KEY, GLOBAL_IPV6_KEY]));
    NetworkReachability::from_globals(globals.get(GLOBAL_IPV4_KEY), globals.get(GLOBAL_IPV6_KEY))
}

pub fn read_network_identity(copy: &CopyNetworkValues<'_>) -> Option<String> {
    let globals = copy(&keys(&[GLOBAL_IPV4_KEY, GLOBAL_IPV6_KEY, GLOBAL_DNS_KEY]));
    let reachability = NetworkReachability::from_globals(
        globals.get(GLOBAL_IPV4_KEY),
        globals.get(GLOBAL_IPV6_KEY),
    );
    let service = reachability
        .ipv4_service
        .as_deref()
        .map(|id| (service_key(id, "IPv4"), copy(&[service_key(id, "IPv4")])));
    let primary_ipv4_service = service.as_ref().and_then(|(key, values)| values.get(key));
    network_identity(
        &reachability,
        primary_ipv4_service,
        globals.get(GLOBAL_DNS_KEY),
    )
}

/// An empty set when `Global/DNS` cannot be read, so a failed read clears the
/// published routes instead of keeping those of a previous network.
pub fn read_search_domain_routes(copy: &CopyNetworkValues<'_>) -> Vec<EphemeralRoute> {
    let values = copy(&keys(&[GLOBAL_DNS_KEY]));
    let Some(global_dns) = values.get(GLOBAL_DNS_KEY) else {
        return Vec::new();
    };
    let mut search_domains =
        string_array_field(Some(global_dns), "SearchDomains").unwrap_or_default();
    if let Some(domain_name) = string_field(Some(global_dns), "DomainName") {
        search_domains.push(domain_name.to_owned());
    }
    search_domain_routes(&search_domains, &server_addresses(Some(global_dns), None))
}

/// A failed read reports a disconnected network, which makes the resolver
/// drop a NAT64 prefix instead of keeping one from a previous network.
pub fn read_network_profile(
    copy: &CopyNetworkValues<'_>,
    interface_index: &dyn Fn(&str) -> u32,
) -> NetworkProfileSnapshot {
    let globals = copy(&keys(&[GLOBAL_IPV4_KEY, GLOBAL_IPV6_KEY]));
    let global_ipv4 = globals.get(GLOBAL_IPV4_KEY);
    let global_ipv6 = globals.get(GLOBAL_IPV6_KEY);
    let service = string_field(global_ipv4, "PrimaryService")
        .or_else(|| string_field(global_ipv6, "PrimaryService"))
        .map(|id| {
            let key = service_key(id, "DNS");
            let values = copy(std::slice::from_ref(&key));
            (key, values)
        });
    let service_dns = service.as_ref().and_then(|(key, values)| values.get(key));
    network_profile(global_ipv4, global_ipv6, service_dns, interface_index)
}

pub fn read_dhcp_dns_servers(copy: &CopyNetworkValues<'_>) -> Vec<String> {
    let globals = copy(&keys(&[GLOBAL_DNS_KEY, GLOBAL_IPV4_KEY]));
    let dhcp = string_field(globals.get(GLOBAL_IPV4_KEY), "PrimaryService").map(|id| {
        let key = service_key(id, "DHCP");
        let values = copy(std::slice::from_ref(&key));
        (key, values)
    });
    let primary_service_dhcp = dhcp.as_ref().and_then(|(key, values)| values.get(key));
    dhcp_dns_servers(globals.get(GLOBAL_DNS_KEY), primary_service_dhcp)
}

#[cfg(test)]
mod tests;
