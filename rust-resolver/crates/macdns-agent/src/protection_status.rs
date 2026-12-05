// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

//! The one owner of the protection status the App shows.
//!
//! Headline, message, icon and the Overview health rows all come from one
//! [`ProtectionStatusInput`]. A provider in bypass or of unknown state never
//! reads as active, and plaintext forwarding is a degraded state of its own.
//! The App owns the words and icons for each value.
//!
//! The provider's state reaches the App only inside the Agent's runtime
//! snapshot. A snapshot without one, or one the App could not read, makes the
//! provider unknown, never intercepting.

/// Why the DNS Proxy provider bypasses, from its `ProxyInterceptionReason`
/// (`Sources/DNSProxyExtension/ProxyInterceptionState.swift`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassReason {
    Starting,
    AgentUnavailable,
    SessionUnavailable,
    ResolverNotReady,
    ProbeFailed,
    DnsDestinationsUnavailable,
    Stopping,
    /// No reason, or one from a newer extension this build does not know.
    Unknown,
}

impl BypassReason {
    /// Reads the provider's wire value, the raw value of its
    /// `ProxyInterceptionReason`.
    pub fn from_provider(raw: Option<&str>) -> Self {
        match raw {
            Some("starting") => Self::Starting,
            Some("agentUnavailable") => Self::AgentUnavailable,
            Some("sessionUnavailable") => Self::SessionUnavailable,
            Some("resolverNotReady") => Self::ResolverNotReady,
            Some("probeFailed") => Self::ProbeFailed,
            Some("dnsDestinationsUnavailable") => Self::DnsDestinationsUnavailable,
            Some("stopping") => Self::Stopping,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Starting => "starting",
            Self::AgentUnavailable => "agent_unavailable",
            Self::SessionUnavailable => "session_unavailable",
            Self::ResolverNotReady => "resolver_not_ready",
            Self::ProbeFailed => "probe_failed",
            Self::DnsDestinationsUnavailable => "dns_destinations_unavailable",
            Self::Stopping => "stopping",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderState {
    Intercepting,
    Bypass(BypassReason),
    Unknown,
}

impl ProviderState {
    /// Reads the snapshot's `proxyInterceptionState` and reason. A state
    /// from a newer extension is unknown.
    pub fn from_snapshot(state: Option<&str>, reason: Option<&str>) -> Self {
        match state {
            Some("intercepting") => Self::Intercepting,
            Some("bypass") => Self::Bypass(BypassReason::from_provider(reason)),
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Intercepting => "intercepting",
            Self::Bypass(_) => "bypass",
            Self::Unknown => "unknown",
        }
    }

    pub const fn bypass_reason(self) -> Option<BypassReason> {
        match self {
            Self::Bypass(reason) => Some(reason),
            _ => None,
        }
    }
}

/// What the App knows about its persisted configuration
/// (`PersistedStateAvailability`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigurationAvailability {
    Loading,
    Unavailable,
    InvalidConfiguration,
    Loaded,
    AgentSetupRequired,
}

impl ConfigurationAvailability {
    pub fn from_wire(raw: &str) -> Option<Self> {
        Some(match raw {
            "loading" => Self::Loading,
            "unavailable" => Self::Unavailable,
            "invalid_configuration" => Self::InvalidConfiguration,
            "loaded" => Self::Loaded,
            "agent_setup_required" => Self::AgentSetupRequired,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionStatusInput {
    /// The user's protection preference.
    pub is_enabled: bool,
    /// `NEDNSProxyManager` is enabled. Only the App can read it.
    pub dns_proxy_enabled: bool,
    /// The DNS Proxy system extension is activated.
    pub extension_active: bool,
    pub availability: ConfigurationAvailability,
    pub services_running: bool,
    pub captive_portal_detected: bool,
    pub forwarding: bool,
    pub provider: ProviderState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtectionStatus {
    /// The preference is off.
    Ready,
    /// Enabled, resolver not running yet.
    Starting,
    /// Resolver running without the DNS Proxy manager enabled.
    DnsProxyInactive,
    /// Captive-portal compatibility bypass.
    CaptiveBypass,
    /// The provider answered and is deliberately bypassing.
    ProviderBypass,
    /// The provider could not be queried.
    ProviderUnknown,
    /// Intercepting, but resolving through plaintext forwarding.
    DegradedForwarding,
    /// Intercepting on the encrypted path.
    Active,
}

impl ProtectionStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::Starting => "starting",
            Self::DnsProxyInactive => "dns_proxy_inactive",
            Self::CaptiveBypass => "captive_bypass",
            Self::ProviderBypass => "provider_bypass",
            Self::ProviderUnknown => "provider_unknown",
            Self::DegradedForwarding => "degraded_forwarding",
            Self::Active => "active",
        }
    }

    pub const fn is_protection_active(self) -> bool {
        matches!(self, Self::Active | Self::DegradedForwarding)
    }
}

pub fn protection_status(input: &ProtectionStatusInput) -> ProtectionStatus {
    if !input.is_enabled {
        return ProtectionStatus::Ready;
    }
    if input.captive_portal_detected {
        return ProtectionStatus::CaptiveBypass;
    }
    if !input.services_running {
        return ProtectionStatus::Starting;
    }
    if !input.dns_proxy_enabled {
        return ProtectionStatus::DnsProxyInactive;
    }
    match input.provider {
        ProviderState::Unknown => ProtectionStatus::ProviderUnknown,
        ProviderState::Bypass(_) => ProtectionStatus::ProviderBypass,
        ProviderState::Intercepting if input.forwarding => ProtectionStatus::DegradedForwarding,
        ProviderState::Intercepting => ProtectionStatus::Active,
    }
}

/// Colour family of the Settings status badge.
pub fn status_tone(
    availability: ConfigurationAvailability,
    status: ProtectionStatus,
) -> &'static str {
    match availability {
        ConfigurationAvailability::Loading | ConfigurationAvailability::Unavailable => "waiting",
        ConfigurationAvailability::InvalidConfiguration => "configuration_error",
        ConfigurationAvailability::Loaded | ConfigurationAvailability::AgentSetupRequired => {
            match status {
                ProtectionStatus::Active => "active",
                ProtectionStatus::DegradedForwarding => "degraded",
                _ => "inactive",
            }
        }
    }
}

/// How the resolver answers, from the provider's point of view.
pub fn resolver_mode(provider: ProviderState, forwarding: bool) -> &'static str {
    match provider {
        ProviderState::Intercepting if forwarding => "forwarding",
        ProviderState::Intercepting => "encrypted",
        ProviderState::Bypass(_) => "paused",
        ProviderState::Unknown => "unknown",
    }
}

/// The Interception health row. The snapshot describes the provider only
/// while the DNS Proxy is on: with it off, macOS sends the provider nothing.
pub fn health_interception(input: &ProtectionStatusInput) -> &'static str {
    if input.dns_proxy_enabled {
        input.provider.as_str()
    } else {
        "off"
    }
}

/// The System Extension health row. An extension left installed while the DNS
/// Proxy is off does nothing, so it does not read as active.
pub fn health_system_extension(input: &ProtectionStatusInput) -> &'static str {
    match (input.extension_active, input.dns_proxy_enabled) {
        (false, _) => "inactive",
        (true, true) => "extension_active",
        (true, false) => "installed",
    }
}

/// The Resolver health row shows the reported mode only while it runs.
pub fn health_resolver_mode(input: &ProtectionStatusInput) -> &'static str {
    if input.services_running {
        "reported"
    } else {
        "stopped"
    }
}

/// Whether the App should retry fetching runtime state until interception settles.
pub fn runtime_state_needs_refresh(
    has_state: bool,
    transition_in_progress: bool,
    services_running: bool,
    captive_portal_detected: bool,
    provider: ProviderState,
) -> bool {
    if !has_state || transition_in_progress {
        return true;
    }
    if !services_running || captive_portal_detected {
        return false;
    }
    match provider {
        ProviderState::Intercepting => false,
        ProviderState::Bypass(BypassReason::Stopping) => false,
        ProviderState::Bypass(_) | ProviderState::Unknown => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROVIDERS: [ProviderState; 4] = [
        ProviderState::Intercepting,
        ProviderState::Bypass(BypassReason::AgentUnavailable),
        ProviderState::Bypass(BypassReason::Unknown),
        ProviderState::Unknown,
    ];

    /// "Active" and the active headline go together, and only with every
    /// layer on.
    #[test]
    fn active_needs_every_layer_and_protection_active_follows_the_status() {
        for bits in 0..32u8 {
            for provider in PROVIDERS {
                let input = ProtectionStatusInput {
                    is_enabled: bits & 1 != 0,
                    services_running: bits & 2 != 0,
                    dns_proxy_enabled: bits & 4 != 0,
                    forwarding: bits & 8 != 0,
                    captive_portal_detected: bits & 16 != 0,
                    extension_active: true,
                    availability: ConfigurationAvailability::Loaded,
                    provider,
                };
                let status = protection_status(&input);
                assert_eq!(
                    status.is_protection_active(),
                    matches!(
                        status,
                        ProtectionStatus::Active | ProtectionStatus::DegradedForwarding
                    )
                );
                let every_layer = input.is_enabled
                    && input.services_running
                    && input.dns_proxy_enabled
                    && !input.captive_portal_detected
                    && provider == ProviderState::Intercepting;
                assert_eq!(
                    status == ProtectionStatus::Active,
                    every_layer && !input.forwarding,
                    "{input:?}"
                );
                assert_eq!(
                    status == ProtectionStatus::DegradedForwarding,
                    every_layer && input.forwarding,
                    "{input:?}"
                );
            }
        }
    }

    #[test]
    fn runtime_state_needs_refresh_matches_interception_settling_rules() {
        assert!(runtime_state_needs_refresh(
            false,
            false,
            false,
            false,
            ProviderState::Intercepting
        ));
        assert!(runtime_state_needs_refresh(
            true,
            true,
            false,
            true,
            ProviderState::Intercepting
        ));
        assert!(!runtime_state_needs_refresh(
            true,
            false,
            false,
            false,
            ProviderState::Unknown
        ));
        assert!(!runtime_state_needs_refresh(
            true,
            false,
            true,
            true,
            ProviderState::Unknown
        ));
        assert!(!runtime_state_needs_refresh(
            true,
            false,
            true,
            false,
            ProviderState::Intercepting
        ));
        assert!(!runtime_state_needs_refresh(
            true,
            false,
            true,
            false,
            ProviderState::Bypass(BypassReason::Stopping)
        ));
        assert!(runtime_state_needs_refresh(
            true,
            false,
            true,
            false,
            ProviderState::Bypass(BypassReason::Starting)
        ));
        assert!(runtime_state_needs_refresh(
            true,
            false,
            true,
            false,
            ProviderState::Unknown
        ));
    }
}
