// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

/// The words and icons of the protection status. The status itself is the
/// core's (`ProtectionStatus.evaluate`): headline, message and icon all read
/// the one `ProtectionStatus`, so the UI cannot show two contradictory
/// security statuses.
public enum ProtectionStatusPolicy {
    public static let unknownStatusMessage = "Protection state unknown"
    public static let degradedForwardingHeadline = "Limited Protection"
    public static let degradedForwardingMessage = "Using this network's DNS, unencrypted"
    public static let encryptedModeMessage = "Encrypted"
    public static let forwardingModeMessage = "This network's DNS"
    public static let dnsProxyInactiveMessage = "MacDNS isn't receiving lookups"
    public static let captiveBypassMessage = "Paused for Wi-Fi sign-in"

    public static func pausedMessage(_ reason: ProtectionStatus.BypassReason?) -> String {
        let detail: String
        switch reason {
        case .starting: detail = "starting"
        case .agentUnavailable: detail = "MacDNS service not running"
        case .sessionUnavailable: detail = "connecting to MacDNS"
        case .resolverNotReady: detail = "getting ready"
        case .probeFailed: detail = "self-check failed"
        case .dnsDestinationsUnavailable: detail = "no network DNS"
        case .stopping: detail = "stopping"
        case .unknown, nil: detail = "unknown reason"
        }
        return "Paused: \(detail)"
    }

    public static func statusMessage(for status: ProtectionStatus) -> String {
        switch status.status {
        case .ready:
            return "Ready"
        case .starting:
            return "Starting..."
        case .dnsProxyInactive:
            return dnsProxyInactiveMessage
        case .captiveBypass:
            return captiveBypassMessage
        case .providerBypass:
            return pausedMessage(status.bypassReason)
        case .providerUnknown:
            return unknownStatusMessage
        case .degradedForwarding:
            return degradedForwardingMessage
        case .active:
            return "Active"
        }
    }

    public static func headline(for status: ProtectionStatus) -> String {
        switch status.status {
        case .active:
            return "Protection Active"
        case .degradedForwarding:
            return degradedForwardingHeadline
        default:
            return "Protection Inactive"
        }
    }

    public static func iconName(for status: ProtectionStatus) -> String {
        status.protectionActive ? "StatusOn" : "StatusOff"
    }

    /// How the resolver answers, from the provider's point of view.
    public static func resolverMode(for status: ProtectionStatus) -> String {
        switch status.resolverMode {
        case .encrypted:
            return encryptedModeMessage
        case .forwarding:
            return forwardingModeMessage
        case .paused:
            return pausedMessage(status.bypassReason)
        case .unknown:
            return unknownStatusMessage
        }
    }
}
