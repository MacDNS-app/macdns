// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use super::*;
use serde_json::json;
use std::cell::RefCell;

fn dict(value: Value) -> NetworkDictionary {
    value.as_object().expect("a JSON object").clone()
}

/// A configd store answering from `values` and recording every key asked.
struct StubStore {
    values: HashMap<String, NetworkDictionary>,
    asked: RefCell<Vec<String>>,
}

impl StubStore {
    fn new(entries: &[(&str, Value)]) -> Self {
        Self {
            values: entries
                .iter()
                .map(|(key, value)| ((*key).to_owned(), dict(value.clone())))
                .collect(),
            asked: RefCell::new(Vec::new()),
        }
    }

    fn copy(&self, keys: &[String]) -> NetworkValues {
        let mut out = NetworkValues::default();
        for key in keys {
            self.asked.borrow_mut().push(key.clone());
            if let Some(value) = self.values.get(key) {
                out.insert(key.clone(), value.clone());
            }
        }
        out
    }

    fn asked(&self) -> Vec<String> {
        self.asked.borrow().clone()
    }
}

fn no_index(_: &str) -> u32 {
    0
}

// ---- Reachability -------------------------------------------------------------

#[test]
fn ipv6_only_configuration_is_connected() {
    let ipv6 = dict(json!({"PrimaryInterface": "en0", "PrimaryService": "SVC-IPV6"}));
    let reachability = NetworkReachability::from_globals(None, Some(&ipv6));
    assert!(reachability.is_connected());
    assert_eq!(reachability.ipv6_interface.as_deref(), Some("en0"));
    assert_eq!(reachability.ipv6_service.as_deref(), Some("SVC-IPV6"));
}

#[test]
fn losing_both_families_disconnects() {
    let ipv4 = dict(json!({"PrimaryInterface": "en0", "PrimaryService": "SVC-IPV4"}));
    let ipv6 = dict(json!({"PrimaryInterface": "en0", "PrimaryService": "SVC-IPV6"}));
    assert!(NetworkReachability::from_globals(Some(&ipv4), Some(&ipv6)).is_connected());

    let empty = dict(json!({}));
    let lost = NetworkReachability::from_globals(Some(&empty), Some(&empty));
    assert!(!lost.is_connected());
    assert_eq!(lost, NetworkReachability::default());
    assert_eq!(
        NetworkReachability::from_globals(None, None),
        NetworkReachability::default()
    );
}

#[test]
fn replacing_the_connected_interface_changes_reachability() {
    let wifi = dict(json!({"PrimaryInterface": "en0", "PrimaryService": "SVC-WIFI"}));
    let ethernet = dict(json!({"PrimaryInterface": "en5", "PrimaryService": "SVC-ETHERNET"}));
    let wifi = NetworkReachability::from_globals(Some(&wifi), None);
    let ethernet = NetworkReachability::from_globals(Some(&ethernet), None);
    assert!(wifi.is_connected());
    assert!(ethernet.is_connected());
    assert_ne!(wifi, ethernet);
}

#[test]
fn reachability_reads_both_global_address_families() {
    let store = StubStore::new(&[(
        GLOBAL_IPV6_KEY,
        json!({"PrimaryInterface": "en0", "PrimaryService": "SVC-IPV6"}),
    )]);
    let reachability = read_reachability(&|keys| store.copy(keys));
    assert_eq!(store.asked(), [GLOBAL_IPV4_KEY, GLOBAL_IPV6_KEY]);
    assert!(reachability.is_connected());
    assert_eq!(reachability.ipv4_interface, None);
    assert_eq!(reachability.ipv6_interface.as_deref(), Some("en0"));
}

#[test]
fn a_primary_interface_of_another_type_is_absent() {
    let ipv4 = dict(json!({"PrimaryInterface": 7, "PrimaryService": ["SVC"]}));
    assert_eq!(
        NetworkReachability::from_globals(Some(&ipv4), None),
        NetworkReachability::default()
    );
}

// ---- Identity -----------------------------------------------------------------

fn identity_store(
    interface: &str,
    service: &str,
    router: Option<&str>,
    resolvers: &[&str],
) -> StubStore {
    let mut entries = vec![(
        GLOBAL_IPV4_KEY.to_owned(),
        json!({"PrimaryInterface": interface, "PrimaryService": service}),
    )];
    if let Some(router) = router {
        entries.push((service_key(service, "IPv4"), json!({"Router": router})));
    }
    if !resolvers.is_empty() {
        entries.push((
            GLOBAL_DNS_KEY.to_owned(),
            json!({"ServerAddresses": resolvers}),
        ));
    }
    let borrowed: Vec<(&str, Value)> = entries
        .iter()
        .map(|(key, value)| (key.as_str(), value.clone()))
        .collect();
    StubStore::new(&borrowed)
}

fn identity_of(store: &StubStore) -> Option<String> {
    read_network_identity(&|keys| store.copy(keys))
}

#[test]
fn identity_binds_to_primary_service_and_interface() {
    let wifi = identity_of(&identity_store("en0", "SVC-WIFI", None, &[]));
    let ethernet = identity_of(&identity_store("en5", "SVC-ETHERNET", None, &[]));
    assert_eq!(wifi.as_deref(), Some("SVC-WIFI|en0||||"));
    assert_ne!(wifi, ethernet);
}

#[test]
fn a_disconnected_network_has_no_identity() {
    assert_eq!(identity_of(&StubStore::new(&[])), None);
}

/// Two Wi-Fi networks joined through the same service on the same interface
/// share that tuple. An approval granted on one must not cover the other.
#[test]
fn two_networks_sharing_service_and_interface_get_distinct_identities() {
    let identity = |router: &str, resolver: &str| {
        identity_of(&identity_store(
            "en0",
            "SVC-WIFI",
            Some(router),
            &[resolver],
        ))
    };
    let hotspot = identity("192.168.1.1", "192.168.1.1");
    assert!(hotspot.is_some());
    assert_ne!(hotspot, identity("10.0.0.1", "10.0.0.1"));
    assert_eq!(hotspot, identity("192.168.1.1", "192.168.1.1"));
}

#[test]
fn identity_is_stable_across_reordered_resolvers() {
    let identity = |resolvers: &[&str]| {
        identity_of(&identity_store(
            "en0",
            "SVC-WIFI",
            Some("192.168.1.1"),
            resolvers,
        ))
    };
    assert!(identity(&["192.168.1.1", "192.168.1.2"]).is_some());
    assert_eq!(
        identity(&["192.168.1.1", "192.168.1.2"]),
        identity(&["192.168.1.2", "192.168.1.1"])
    );
}

#[test]
fn identity_ignores_resolver_text_that_is_not_an_address() {
    let store = identity_store(
        "en0",
        "SVC-WIFI",
        Some("192.168.1.1"),
        &["not-an-ip", "192.168.1.1"],
    );
    assert_eq!(
        identity_of(&store).as_deref(),
        Some("SVC-WIFI|en0|||192.168.1.1|192.168.1.1")
    );
}

#[test]
fn identity_reads_the_router_of_the_primary_ipv4_service() {
    let store = identity_store("en0", "SVC-WIFI", Some("192.168.1.1"), &[]);
    let identity = identity_of(&store);
    assert_eq!(
        store.asked(),
        [
            GLOBAL_IPV4_KEY.to_owned(),
            GLOBAL_IPV6_KEY.to_owned(),
            GLOBAL_DNS_KEY.to_owned(),
            service_key("SVC-WIFI", "IPv4"),
        ]
    );
    assert_eq!(identity.as_deref(), Some("SVC-WIFI|en0|||192.168.1.1|"));
}

#[test]
fn an_ipv6_only_identity_reads_no_ipv4_service() {
    let store = StubStore::new(&[(
        GLOBAL_IPV6_KEY,
        json!({"PrimaryInterface": "en0", "PrimaryService": "SVC-IPV6"}),
    )]);
    assert_eq!(identity_of(&store).as_deref(), Some("||SVC-IPV6|en0||"));
    assert_eq!(
        store.asked(),
        [GLOBAL_IPV4_KEY, GLOBAL_IPV6_KEY, GLOBAL_DNS_KEY]
    );
}

// ---- Search-domain routes -----------------------------------------------------

fn route(domain: &str, server: &str) -> EphemeralRoute {
    EphemeralRoute {
        domain: domain.to_owned(),
        servers: vec![server.to_owned()],
    }
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn discovered_search_domains_pair_with_the_network_resolver() {
    assert_eq!(
        search_domain_routes(
            &strings(&["lan", "office.corp"]),
            &strings(&["192.0.2.53", "192.0.2.54"])
        ),
        [
            route("lan", "192.0.2.53"),
            route("office.corp", "192.0.2.53")
        ]
    );
}

#[test]
fn a_missing_resolver_or_search_domain_produces_no_routes() {
    assert!(search_domain_routes(&strings(&["lan"]), &[]).is_empty());
    assert!(search_domain_routes(&[], &strings(&["192.0.2.53"])).is_empty());
}

#[test]
fn search_domains_are_normalized_and_deduplicated() {
    let routes = search_domain_routes(
        &strings(&["LAN.", " lan ", "", ".", "office.CORP", "\tlan\n"]),
        &strings(&["192.0.2.53"]),
    );
    let domains: Vec<&str> = routes.iter().map(|r| r.domain.as_str()).collect();
    assert_eq!(domains, ["lan", "office.corp"]);
}

#[test]
fn routes_read_search_domains_and_resolvers_from_global_dns() {
    let store = StubStore::new(&[(
        GLOBAL_DNS_KEY,
        json!({
            "SearchDomains": ["lan"],
            "DomainName": "office.corp",
            "ServerAddresses": ["192.0.2.53"],
        }),
    )]);
    assert_eq!(
        read_search_domain_routes(&|keys| store.copy(keys)),
        [
            route("lan", "192.0.2.53"),
            route("office.corp", "192.0.2.53")
        ]
    );
    assert_eq!(store.asked(), [GLOBAL_DNS_KEY]);
}

#[test]
fn routes_skip_an_unusable_first_resolver() {
    let store = StubStore::new(&[(
        GLOBAL_DNS_KEY,
        json!({"SearchDomains": ["lan"], "ServerAddresses": ["0.0.0.0", "192.0.2.53"]}),
    )]);
    assert_eq!(
        read_search_domain_routes(&|keys| store.copy(keys)),
        [route("lan", "192.0.2.53")]
    );
}

#[test]
fn absent_global_dns_produces_no_routes() {
    assert!(read_search_domain_routes(&|keys| StubStore::new(&[]).copy(keys)).is_empty());
}

// ---- Network profile ----------------------------------------------------------

const SERVICE_ID: &str = "EDF52AFC-9A8F-4244-8865-F58ED35DFBDC";

/// The iPhone hotspot as configd reports it: dual-stack, with the hotspot's
/// IPv4 resolver and an unscoped link-local IPv6 resolver.
fn hotspot_entries(with_ipv4: bool) -> Vec<(String, Value)> {
    let mut entries = vec![
        (
            GLOBAL_IPV6_KEY.to_owned(),
            json!({
                "PrimaryInterface": "en0",
                "PrimaryService": SERVICE_ID,
                "Router": "fe80::f004:e1ff:fe89:4364",
            }),
        ),
        (
            GLOBAL_DNS_KEY.to_owned(),
            json!({"ServerAddresses": ["100.100.100.100"]}),
        ),
        (
            service_key(SERVICE_ID, "DNS"),
            json!({"ServerAddresses": ["172.20.10.1", "fe80::f004:e1ff:fe89:4364"]}),
        ),
    ];
    if with_ipv4 {
        entries.push((
            GLOBAL_IPV4_KEY.to_owned(),
            json!({
                "PrimaryInterface": "en0",
                "PrimaryService": SERVICE_ID,
                "Router": "172.20.10.1",
            }),
        ));
    }
    entries
}

fn store_of(entries: &[(String, Value)]) -> StubStore {
    let borrowed: Vec<(&str, Value)> = entries
        .iter()
        .map(|(key, value)| (key.as_str(), value.clone()))
        .collect();
    StubStore::new(&borrowed)
}

#[test]
fn profile_reads_the_primary_service_resolvers_not_the_global_override() {
    let store = store_of(&hotspot_entries(true));
    let profile = read_network_profile(&|keys| store.copy(keys), &|name| {
        if name == "en0" {
            14
        } else {
            0
        }
    });
    assert!(profile.has_ipv4);
    assert!(profile.has_ipv6);
    assert_eq!(profile.primary_interface.as_deref(), Some("en0"));
    assert_eq!(profile.interface_index, 14);
    assert_eq!(
        profile.dns_servers,
        ["172.20.10.1", "fe80::f004:e1ff:fe89:4364"]
    );
    assert_eq!(
        store.asked(),
        [
            GLOBAL_IPV4_KEY.to_owned(),
            GLOBAL_IPV6_KEY.to_owned(),
            service_key(SERVICE_ID, "DNS"),
        ]
    );
}

#[test]
fn an_ipv6_only_network_uses_the_ipv6_primary_service() {
    let store = store_of(&hotspot_entries(false));
    let profile = read_network_profile(&|keys| store.copy(keys), &|_| 14);
    assert!(!profile.has_ipv4);
    assert!(profile.has_ipv6);
    assert_eq!(profile.primary_interface.as_deref(), Some("en0"));
    assert_eq!(profile.dns_servers.len(), 2);
}

#[test]
fn scoped_and_unusable_resolvers_are_normalized() {
    let ipv4 = dict(json!({"PrimaryInterface": "en0", "Router": "192.0.2.1"}));
    let service_dns = dict(json!({"ServerAddresses": [
        "fe80::1%en0", "fe80::1", "0.0.0.0", "ff02::fb", "not-an-ip", "192.0.2.53",
    ]}));
    let profile = network_profile(Some(&ipv4), None, Some(&service_dns), &|name| {
        if name == "en0" {
            11
        } else {
            0
        }
    });
    assert_eq!(profile.dns_servers, ["fe80::1", "192.0.2.53"]);
    assert_eq!(profile.interface_index, 11);
}

/// The resolver refuses a profile with more servers than it queries, so a
/// network handing out a long list must still be published.
#[test]
fn the_resolver_list_is_capped_at_the_resolver_limit() {
    let servers: Vec<String> = (1..=10).map(|n| format!("192.0.2.{n}")).collect();
    let ipv4 = dict(json!({"PrimaryInterface": "en0", "Router": "192.0.2.1"}));
    let service_dns = dict(json!({ "ServerAddresses": servers }));
    let profile = network_profile(Some(&ipv4), None, Some(&service_dns), &|_| 11);
    assert_eq!(profile.dns_servers, servers[..MAX_PROFILE_RESOLVERS]);
}

#[test]
fn a_disconnected_profile_carries_nothing() {
    let store = StubStore::new(&[]);
    let profile = read_network_profile(&|keys| store.copy(keys), &|_| {
        panic!("no interface to look up")
    });
    assert_eq!(profile, NetworkProfileSnapshot::default());
    assert_eq!(store.asked(), [GLOBAL_IPV4_KEY, GLOBAL_IPV6_KEY]);
}

#[test]
fn a_family_counts_only_with_a_router() {
    let ipv4 = dict(json!({"PrimaryInterface": "en0"}));
    let profile = network_profile(Some(&ipv4), None, None, &no_index);
    assert!(!profile.has_ipv4);
    assert_eq!(profile.primary_interface.as_deref(), Some("en0"));
}

// ---- DHCP DNS -----------------------------------------------------------------

#[test]
fn dhcp_servers_follow_global_dns_then_the_primary_service_option_6() {
    let option6 = base64::encode(&[192, 0, 2, 53, 10, 0, 0, 1, 192, 0, 2, 53, 9]);
    let store = StubStore::new(&[
        (
            GLOBAL_DNS_KEY,
            json!({"ServerAddresses": ["10.0.0.1", "0.0.0.0"]}),
        ),
        (
            GLOBAL_IPV4_KEY,
            json!({"PrimaryInterface": "en0", "PrimaryService": "SVC"}),
        ),
        (
            "State:/Network/Service/SVC/DHCP",
            json!({ "Option_6": { DATA_TAG: option6 } }),
        ),
    ]);
    assert_eq!(
        read_dhcp_dns_servers(&|keys| store.copy(keys)),
        ["10.0.0.1", "192.0.2.53"]
    );
    assert_eq!(
        store.asked(),
        [
            GLOBAL_DNS_KEY,
            GLOBAL_IPV4_KEY,
            "State:/Network/Service/SVC/DHCP"
        ]
    );
}

#[test]
fn dhcp_servers_without_a_primary_service_use_global_dns_only() {
    let store = StubStore::new(&[(GLOBAL_DNS_KEY, json!({"ServerAddresses": ["10.0.0.1"]}))]);
    assert_eq!(
        read_dhcp_dns_servers(&|keys| store.copy(keys)),
        ["10.0.0.1"]
    );
    assert_eq!(store.asked(), [GLOBAL_DNS_KEY, GLOBAL_IPV4_KEY]);
}

#[test]
fn an_option_6_that_is_not_tagged_data_is_ignored() {
    let global_dns = dict(json!({"ServerAddresses": ["10.0.0.1"]}));
    for option6 in [
        json!("wAACNQ=="),
        json!({ DATA_TAG: "not base64!" }),
        json!({ DATA_TAG: 7 }),
    ] {
        let dhcp = dict(json!({ "Option_6": option6 }));
        assert_eq!(
            dhcp_dns_servers(Some(&global_dns), Some(&dhcp)),
            ["10.0.0.1"],
            "{option6}"
        );
    }
}

#[test]
fn nothing_readable_yields_no_dhcp_servers() {
    assert!(read_dhcp_dns_servers(&|keys| StubStore::new(&[]).copy(keys)).is_empty());
}

// ---- Change relevance ---------------------------------------------------------

#[test]
fn only_address_and_dns_keys_are_relevant_changes() {
    assert!(is_relevant_change(&strings(&[GLOBAL_IPV4_KEY])));
    assert!(is_relevant_change(&strings(&[
        "State:/Network/Interface",
        "State:/Network/Service/X/DNS"
    ])));
    assert!(!is_relevant_change(&strings(&["State:/Network/Interface"])));
    assert!(!is_relevant_change(&[]));
}

// ---- Change monitor -----------------------------------------------------------

fn connected_on(interface: &str) -> NetworkReachability {
    NetworkReachability {
        ipv4_interface: Some(interface.to_owned()),
        ipv4_service: Some("wifi".to_owned()),
        ..NetworkReachability::default()
    }
}

fn ipv4_change() -> Vec<String> {
    strings(&[GLOBAL_IPV4_KEY])
}

#[test]
fn a_stopped_monitor_is_disconnected_and_ignores_changes() {
    let mut monitor = NetworkChangeMonitor::default();
    assert!(!monitor.is_connected());
    let effects = monitor.keys_changed(&ipv4_change(), 7, || panic!("no read while stopped"));
    assert_eq!(effects, None);
}

#[test]
fn start_reads_reachability_once_and_a_restart_keeps_it() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(7, || connected_on("en0"));
    assert!(monitor.is_connected());
    monitor.start(8, || panic!("a restart rebinds without reading"));
    assert!(monitor.is_connected());
    assert_eq!(monitor.generation(), Some(8));
}

#[test]
fn stop_forgets_reachability() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(7, || connected_on("en0"));
    monitor.stop();
    assert!(!monitor.is_connected());
    assert_eq!(monitor.generation(), None);
}

#[test]
fn irrelevant_keys_are_ignored_without_a_read() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(7, NetworkReachability::default);
    let effects = monitor.keys_changed(&strings(&["State:/Network/Interface"]), 7, || {
        panic!("unrelated keys must not trigger a read")
    });
    assert_eq!(effects, None);
}

#[test]
fn a_change_from_a_previous_lifecycle_is_ignored() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(8, NetworkReachability::default);
    let effects = monitor.keys_changed(&ipv4_change(), 7, || panic!("stale change must not read"));
    assert_eq!(effects, None);
}

#[test]
fn a_connectivity_flip_reports_a_status_change_and_schedules_the_config_change() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(9, NetworkReachability::default);

    let effects = monitor
        .keys_changed(&ipv4_change(), 9, || connected_on("en0"))
        .expect("relevant change");
    assert_eq!(effects.status_changed, Some(true));
    assert_eq!(effects.config_change.generation, 9);
    assert!(effects.config_change.is_connected);
    assert!(monitor.is_connected());
    assert!(monitor.config_change_is_current(&effects.config_change));
}

#[test]
fn an_unchanged_connectivity_reports_only_the_config_change() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(9, || connected_on("en0"));
    let effects = monitor
        .keys_changed(&ipv4_change(), 9, || connected_on("en5"))
        .expect("relevant change");
    assert_eq!(effects.status_changed, None);
    assert!(effects.config_change.is_connected);
}

#[test]
fn a_newer_change_supersedes_the_pending_config_change() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(9, || connected_on("en0"));
    let first = monitor
        .keys_changed(&ipv4_change(), 9, || connected_on("en0"))
        .unwrap()
        .config_change;
    let second = monitor
        .keys_changed(&ipv4_change(), 9, NetworkReachability::default)
        .unwrap();
    assert_eq!(second.status_changed, Some(false));
    assert!(!monitor.config_change_is_current(&first));
    assert!(monitor.config_change_is_current(&second.config_change));
    assert!(!second.config_change.is_connected);
}

/// A restart for a new lifecycle cancels the debounced change of the old one.
#[test]
fn a_rebind_cancels_the_config_change_of_the_previous_lifecycle() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(7, || connected_on("en0"));
    let pending = monitor
        .keys_changed(&ipv4_change(), 7, || connected_on("en0"))
        .unwrap()
        .config_change;
    monitor.start(8, || panic!("a restart rebinds without reading"));
    assert!(!monitor.config_change_is_current(&pending));
}

#[test]
fn stop_cancels_the_pending_config_change() {
    let mut monitor = NetworkChangeMonitor::default();
    monitor.start(7, || connected_on("en0"));
    let pending = monitor
        .keys_changed(&ipv4_change(), 7, || connected_on("en0"))
        .unwrap()
        .config_change;
    monitor.stop();
    assert!(!monitor.config_change_is_current(&pending));
    monitor.start(7, || connected_on("en0"));
    assert!(
        !monitor.config_change_is_current(&pending),
        "a stop and a start at the same generation still retire the old change"
    );
}

// ---- Host defaults: a shell that only copies values -------------------------

struct CopyOnlyHost {
    store: Vec<(String, Value)>,
}

impl crate::traits::AgentPlatformHost for CopyOnlyHost {
    fn ensure_directories_exist(&self) -> Result<(), String> {
        Ok(())
    }
    fn start_network_monitor(&self, _: u64) -> bool {
        true
    }
    fn stop_network_monitor(&self) {}
    fn start_wake_monitor(&self, _: u64) {}
    fn stop_wake_monitor(&self) {}
    fn proxy_control_ensure_session(&self) {}
    fn proxy_control_disconnect(&self) {}
    fn proxy_control_state_report(&self, _: u64) -> crate::traits::ProxyControlStateReport {
        Default::default()
    }
    fn post_darwin_notification(&self, _: crate::traits::DarwinNotificationKind) {}
    fn copy_network_values(&self, keys: &[String]) -> NetworkValues {
        store_of(&self.store).copy(keys)
    }
    fn interface_index(&self, name: &str) -> u32 {
        if name == "en0" {
            14
        } else {
            0
        }
    }
}

#[test]
fn every_network_fact_of_the_host_derives_from_copied_values() {
    use crate::traits::AgentPlatformHost;
    let mut store = hotspot_entries(true);
    store.push((
        GLOBAL_DNS_KEY.to_owned(),
        json!({"ServerAddresses": ["172.20.10.1"], "SearchDomains": ["lan"]}),
    ));
    store.retain(|(key, value)| key != GLOBAL_DNS_KEY || value.get("SearchDomains").is_some());
    store.push((
        service_key(SERVICE_ID, "IPv4"),
        json!({"Router": "172.20.10.1"}),
    ));
    let host = CopyOnlyHost { store };

    assert!(host.is_network_connected());
    assert_eq!(
        host.current_network_identity().as_deref(),
        Some(format!("{SERVICE_ID}|en0|{SERVICE_ID}|en0|172.20.10.1|172.20.10.1").as_str())
    );
    assert_eq!(host.dhcp_dns_servers(), ["172.20.10.1"]);
    assert_eq!(
        host.current_ephemeral_routes(),
        [route("lan", "172.20.10.1")]
    );
    let profile = host.current_network_profile();
    assert_eq!(profile.interface_index, 14);
    assert_eq!(
        profile.dns_servers,
        ["172.20.10.1", "fe80::f004:e1ff:fe89:4364"]
    );

    let empty = CopyOnlyHost { store: Vec::new() };
    assert!(!empty.is_network_connected());
    assert_eq!(empty.current_network_identity(), None);
    assert!(empty.dhcp_dns_servers().is_empty());
    assert!(empty.current_ephemeral_routes().is_empty());
    assert_eq!(
        empty.current_network_profile(),
        NetworkProfileSnapshot::default()
    );
}
