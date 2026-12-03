// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// Every fact the App holds when it asks for the protection status.
///
/// `dnsProxyEnabled` and `extensionActive` come from `NEDNSProxyManager` and
/// the system extension, which only the App reads. The provider's state comes
/// only from the Agent's runtime snapshot.
public struct ProtectionStatusInput: Equatable, Sendable {
    /// What the App knows about its persisted configuration.
    public enum Availability: String, Sendable {
        case loading
        case unavailable
        case invalidConfiguration = "invalid_configuration"
        case loaded
        case agentSetupRequired = "agent_setup_required"
    }

    /// The DNS Proxy provider's state as the Agent's runtime snapshot reports
    /// it, raw, so a value from a newer extension reaches the core unchanged.
    public struct ProviderReport: Equatable, Sendable {
        public let interceptionState: String?
        public let interceptionReason: String?
        public let forwarding: Bool

        public init(interceptionState: String?, interceptionReason: String?, forwarding: Bool) {
            self.interceptionState = interceptionState
            self.interceptionReason = interceptionReason
            self.forwarding = forwarding
        }

        /// The App holds no readable snapshot, so the provider is unknown.
        public static let unreadable = ProviderReport(
            interceptionState: nil, interceptionReason: nil, forwarding: false)
    }

    public let isEnabled: Bool
    public let dnsProxyEnabled: Bool
    public let extensionActive: Bool
    public let availability: Availability
    public let servicesRunning: Bool
    public let captivePortalDetected: Bool
    public let provider: ProviderReport

    public init(
        isEnabled: Bool,
        dnsProxyEnabled: Bool,
        extensionActive: Bool,
        availability: Availability,
        servicesRunning: Bool,
        captivePortalDetected: Bool,
        provider: ProviderReport
    ) {
        self.isEnabled = isEnabled
        self.dnsProxyEnabled = dnsProxyEnabled
        self.extensionActive = extensionActive
        self.availability = availability
        self.servicesRunning = servicesRunning
        self.captivePortalDetected = captivePortalDetected
        self.provider = provider
    }
}

/// The protection status the core decides (`protection_status` of
/// `dns_agent_eval_json`, `macdns-agent/src/protection_status.rs`). The App
/// maps each value to its words and icons in `ProtectionStatusPolicy`.
public struct ProtectionStatus: Equatable, Sendable {
    public enum Status: String, Sendable {
        case ready
        case starting
        case dnsProxyInactive = "dns_proxy_inactive"
        case captiveBypass = "captive_bypass"
        case providerBypass = "provider_bypass"
        case providerUnknown = "provider_unknown"
        case degradedForwarding = "degraded_forwarding"
        case active
    }

    /// Why the provider bypasses. `unknown` covers no reason and a reason
    /// from a newer extension.
    public enum BypassReason: String, Sendable, CaseIterable {
        case starting
        case agentUnavailable = "agent_unavailable"
        case sessionUnavailable = "session_unavailable"
        case resolverNotReady = "resolver_not_ready"
        case probeFailed = "probe_failed"
        case dnsDestinationsUnavailable = "dns_destinations_unavailable"
        case stopping
        case unknown
    }

    /// Colour family of the Settings status badge.
    public enum Tone: String, Sendable {
        case active, degraded, inactive, waiting
        case configurationError = "configuration_error"
    }

    public enum ResolverMode: String, Sendable {
        case encrypted, forwarding, paused, unknown
    }

    public enum HealthInterception: String, Sendable {
        case off, intercepting, bypass, unknown
    }

    public enum HealthSystemExtension: String, Sendable {
        case extensionActive = "extension_active"
        case installed, inactive
    }

    public enum HealthResolverMode: String, Sendable {
        case reported, stopped
    }

    public let status: Status
    /// Non-nil exactly when the provider bypasses.
    public let bypassReason: BypassReason?
    public let protectionActive: Bool
    public let tone: Tone
    public let resolverMode: ResolverMode
    public let healthInterception: HealthInterception
    public let healthSystemExtension: HealthSystemExtension
    public let healthResolverMode: HealthResolverMode

    public init(
        status: Status,
        bypassReason: BypassReason?,
        protectionActive: Bool,
        tone: Tone,
        resolverMode: ResolverMode,
        healthInterception: HealthInterception,
        healthSystemExtension: HealthSystemExtension,
        healthResolverMode: HealthResolverMode
    ) {
        self.status = status
        self.bypassReason = bypassReason
        self.protectionActive = protectionActive
        self.tone = tone
        self.resolverMode = resolverMode
        self.healthInterception = healthInterception
        self.healthSystemExtension = healthSystemExtension
        self.healthResolverMode = healthResolverMode
    }

    /// What the App shows when the core cannot answer: the provider is
    /// unknown, never intercepting, and protection is not active.
    public static let undecided = ProtectionStatus(
        status: .providerUnknown,
        bypassReason: nil,
        protectionActive: false,
        tone: .inactive,
        resolverMode: .unknown,
        healthInterception: .unknown,
        healthSystemExtension: .inactive,
        healthResolverMode: .reported
    )

    /// The core's answer for `input`, or `undecided` when it cannot answer.
    /// The failure is logged by `AgentOp`.
    public static func evaluate(_ input: ProtectionStatusInput, dylib: CoreDylib = .shared) -> ProtectionStatus {
        let op = "protection_status"
        let meta: [String: Any] = [
            "op": op,
            "is_enabled": input.isEnabled,
            "dns_proxy_enabled": input.dnsProxyEnabled,
            "extension_active": input.extensionActive,
            "availability": input.availability.rawValue,
            "services_running": input.servicesRunning,
            "captive_portal_detected": input.captivePortalDetected,
            "forwarding": input.provider.forwarding,
            "proxy_interception_state": input.provider.interceptionState ?? NSNull(),
            "proxy_interception_reason": input.provider.interceptionReason ?? NSNull(),
        ]
        let decoded = AgentOp.run(meta, dylib: dylib).flatMap { decode($0, op: op) }
        return (try? decoded.get()) ?? .undecided
    }

    private static func decode(_ data: [String: Any], op: String) -> Result<ProtectionStatus, ConfigOpError> {
        Result {
            ProtectionStatus(
                status: try ConfigOp.choice(data, "status", op: op).get(),
                bypassReason: try ConfigOp.nullableChoice(data, "bypass_reason", op: op).get(),
                protectionActive: try ConfigOp.boolean(data, "protection_active", op: op).get(),
                tone: try ConfigOp.choice(data, "tone", op: op).get(),
                resolverMode: try ConfigOp.choice(data, "resolver_mode", op: op).get(),
                healthInterception: try ConfigOp.choice(data, "health_interception", op: op).get(),
                healthSystemExtension: try ConfigOp.choice(data, "health_system_extension", op: op).get(),
                healthResolverMode: try ConfigOp.choice(data, "health_resolver_mode", op: op).get()
            )
        }
        .mapError { $0 as? ConfigOpError ?? .malformedExchange(op: op) }
    }
}
