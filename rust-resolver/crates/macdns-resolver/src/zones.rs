// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

use crate::runtime::{SessionResolver, SessionRuntimeProvider, SessionScope};
use dashmap::DashMap;
use hickory_resolver::config::{NameServerConfig, ResolverConfig, ResolverOpts};
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::Arc;

use crate::domain_name::{canonicalize, canonicalize_lookup, NameRole};

/// One entry in the zone table: a forward zone and the recursive (RD=1)
/// resolver that serves it.
#[derive(Clone)]
pub struct ZoneEntry {
    pub resolver: Arc<SessionResolver>,
    pub forward_ip: IpAddr,
}

pub struct ForwardZones {
    zones: DashMap<String, ZoneEntry>,
}

impl ForwardZones {
    pub fn new() -> Self {
        Self {
            zones: DashMap::new(),
        }
    }

    pub fn upsert_with_scope(
        &self,
        apex: &str,
        forward_ip: &str,
        scope: Option<Arc<SessionScope>>,
    ) -> Result<(), String> {
        self.upsert_inner(apex, forward_ip, scope)
    }

    /// Registers a forward zone over a resolver the test built, so it can
    /// target a local server on any port.
    #[cfg(test)]
    pub(crate) fn upsert_for_test(&self, apex: &str, resolver: SessionResolver) {
        let apex = canonicalize(apex, NameRole::ForwardZone).unwrap();
        self.zones.insert(
            apex,
            ZoneEntry {
                resolver: Arc::new(resolver),
                forward_ip: IpAddr::from([127, 0, 0, 1]),
            },
        );
    }

    fn upsert_inner(
        &self,
        apex: &str,
        forward_ip: &str,
        scope: Option<Arc<SessionScope>>,
    ) -> Result<(), String> {
        let ip = IpAddr::from_str(forward_ip).map_err(|e| e.to_string())?;
        validate_forward_target(ip)?;
        let resolver = build_zone_resolver(ip, scope)?;
        let apex = canonicalize(apex, NameRole::ForwardZone)?;
        self.zones.insert(
            apex,
            ZoneEntry {
                resolver: Arc::new(resolver),
                forward_ip: ip,
            },
        );
        Ok(())
    }

    /// Builds fresh resolver state without mutating a pinned policy snapshot.
    pub fn rebuilt_copy_with_scope(&self, scope: Option<Arc<SessionScope>>) -> (Self, usize) {
        let copy = Self::new();
        let mut rebuilt = 0usize;
        for entry in self.zones.iter() {
            let mut next = entry.value().clone();
            match build_zone_resolver(entry.forward_ip, scope.clone()) {
                Ok(r) => {
                    next.resolver = Arc::new(r);
                    rebuilt += 1;
                }
                Err(e) => log::warn!("zone rebuild for {}: {}", entry.key(), e),
            }
            copy.zones.insert(entry.key().clone(), next);
        }
        (copy, rebuilt)
    }

    pub fn entry_for(&self, domain: &str) -> Option<ZoneEntry> {
        self.entry_with_apex_for(domain).map(|(_, entry)| entry)
    }

    /// Same longest-suffix walk as `entry_for`, but also returns the matched
    /// apex. The query pipeline needs it to compare zone specificity against
    /// a matched override apex, so a `corp.example.com` forward zone keeps
    /// serving `db.corp.example.com` even when an `example.com` override
    /// exists.
    pub fn entry_with_apex_for(&self, domain: &str) -> Option<(String, ZoneEntry)> {
        let d = normalize(domain);
        if let Some(r) = self.zones.get(&d) {
            return Some((d, r.clone()));
        }
        let mut rest = d.as_str();
        while let Some(dot) = rest.find('.') {
            let parent = &rest[dot + 1..];
            if parent.is_empty() {
                break;
            }
            if let Some(r) = self.zones.get(parent) {
                return Some((parent.to_string(), r.clone()));
            }
            rest = parent;
        }
        None
    }
}

impl Default for ForwardZones {
    fn default() -> Self {
        Self::new()
    }
}

fn normalize(d: &str) -> String {
    canonicalize_lookup(d)
}

/// Rejects addresses that can never answer a DNS query, so a routed namespace
/// is not black-holed until `FORWARD_LOOKUP_TIMEOUT` expires. Loopback and
/// host-owned addresses stay valid because a local resolver may legitimately
/// listen on port 53. Shared with `forward.rs` so captive and global
/// forwarding apply the same rule as zones. The rule itself is
/// `macdns_config::address::unusable_kind`, shared with the configuration
/// writers.
pub(crate) fn validate_forward_target(ip: IpAddr) -> Result<(), String> {
    match macdns_config::address::unusable_kind(ip) {
        Some(kind) => Err(format!("forward target {ip} is a {kind} address")),
        None => Ok(()),
    }
}

fn build_zone_opts() -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    // Forward zones usually target private authorities. Validating their
    // unsigned split-DNS negatives causes bogus SERVFAILs; public DoH remains
    // the DNSSEC validation path.
    opts.validate = false;
    // The resolver owns the DNS cache, so hickory's internal one stays off.
    opts.cache_size = 0;
    opts.case_randomization = false;
    opts
}

#[cfg(test)]
static TEST_ZONE_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);

#[cfg(test)]
pub(crate) fn set_test_zone_port(port: u16) {
    TEST_ZONE_PORT.store(port, std::sync::atomic::Ordering::Release);
}

fn build_zone_resolver(
    ip: IpAddr,
    scope: Option<Arc<SessionScope>>,
) -> Result<SessionResolver, String> {
    #[cfg(test)]
    let name_server = {
        let mut ns = NameServerConfig::udp_and_tcp(ip);
        let port = TEST_ZONE_PORT.load(std::sync::atomic::Ordering::Acquire);
        if port != 0 {
            for connection in &mut ns.connections {
                connection.port = port;
            }
        }
        ns
    };
    #[cfg(not(test))]
    let name_server = NameServerConfig::udp_and_tcp(ip);
    let cfg = ResolverConfig::from_parts(None, vec![], vec![name_server]);
    SessionResolver::builder_with_config(cfg, SessionRuntimeProvider::for_optional_scope(scope))
        .with_options(build_zone_opts())
        .build()
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forward_zone_resolver_keeps_rd_on() {
        assert!(
            build_zone_opts().recursion_desired,
            "forward zone must keep RD=1"
        );
    }

    #[test]
    fn zone_resolvers_do_not_validate_split_dns() {
        let opts = crate::config::ResolverOptions {
            dnssec: true,
            ..Default::default()
        };
        crate::config::set(opts);
        assert!(!build_zone_opts().validate);
        crate::config::set(crate::config::ResolverOptions::default());
    }

    #[test]
    fn matches_exact_and_subdomain() {
        let z = ForwardZones::new();
        z.upsert_with_scope("internal.corp", "10.0.0.1", None)
            .unwrap();
        assert!(z.entry_for("internal.corp").is_some());
        assert!(z.entry_for("host.internal.corp").is_some());
        assert!(z.entry_for("external.example.com").is_none());
    }

    #[test]
    fn idn_zone_matches_wire_ascii_name() {
        let z = ForwardZones::new();
        z.upsert_with_scope("münchen.de", "10.0.0.1", None).unwrap();

        assert!(z.entry_for("host.xn--mnchen-3ya.de").is_some());
    }

    #[test]
    fn entry_with_apex_reports_the_longest_matched_suffix() {
        let z = ForwardZones::new();
        z.upsert_with_scope("example.com", "10.0.0.1", None)
            .unwrap();
        z.upsert_with_scope("corp.example.com", "10.0.0.2", None)
            .unwrap();

        let (apex, entry) = z.entry_with_apex_for("db.corp.example.com").unwrap();
        assert_eq!(apex, "corp.example.com");
        assert_eq!(entry.forward_ip.to_string(), "10.0.0.2");

        let (apex, entry) = z.entry_with_apex_for("www.example.com").unwrap();
        assert_eq!(apex, "example.com");
        assert_eq!(entry.forward_ip.to_string(), "10.0.0.1");

        assert!(z.entry_with_apex_for("example.net").is_none());
    }

    #[test]
    fn invalid_ip_rejected() {
        let z = ForwardZones::new();
        assert!(z
            .upsert_with_scope("internal.corp", "not-an-ip", None)
            .is_err());
    }

    #[test]
    fn unusable_forward_targets_rejected() {
        let z = ForwardZones::new();
        for ip in [
            "0.0.0.0",
            "255.255.255.255",
            "224.0.0.251",
            "::",
            "ff02::fb",
        ] {
            assert!(
                z.upsert_with_scope("internal.corp", ip, None).is_err(),
                "{ip} must not be accepted as a forward target"
            );
        }
        assert!(z.entry_for("internal.corp").is_none());
    }

    #[test]
    fn loopback_and_host_owned_forward_targets_accepted() {
        let z = ForwardZones::new();
        assert!(z
            .upsert_with_scope("internal.corp", "127.0.0.1", None)
            .is_ok());
        assert!(z.upsert_with_scope("v6.corp", "::1", None).is_ok());
        assert!(z.upsert_with_scope("host.corp", "10.0.0.1", None).is_ok());
    }

    #[test]
    fn rebuilt_copy_swaps_resolvers_preserving_mapping() {
        let z = ForwardZones::new();
        z.upsert_with_scope("internal.corp", "10.0.0.1", None)
            .unwrap();
        z.upsert_with_scope("other.corp", "10.0.0.2", None).unwrap();

        let before_internal = Arc::as_ptr(&z.entry_for("internal.corp").unwrap().resolver) as usize;
        let before_other = Arc::as_ptr(&z.entry_for("other.corp").unwrap().resolver) as usize;

        let (rebuilt_zones, rebuilt) = z.rebuilt_copy_with_scope(None);
        assert_eq!(rebuilt, 2);

        let after_internal_entry = rebuilt_zones.entry_for("internal.corp").unwrap();
        let after_other_entry = rebuilt_zones.entry_for("other.corp").unwrap();

        assert_ne!(
            before_internal,
            Arc::as_ptr(&after_internal_entry.resolver) as usize
        );
        assert_ne!(
            before_other,
            Arc::as_ptr(&after_other_entry.resolver) as usize
        );
        assert_eq!(after_internal_entry.forward_ip.to_string(), "10.0.0.1");
        assert_eq!(after_other_entry.forward_ip.to_string(), "10.0.0.2");
    }
}
