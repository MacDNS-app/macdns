// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

/// How much of the DNS security model a suspected captive portal may switch
/// off.
public enum CaptivePortalCompatibilityMode: String, Codable, Equatable, Sendable {
    /// No portal suspicion. Full protection.
    case none
    /// A portal is suspected. Queries are routed through the current network's
    /// DHCP resolvers while the DNS Proxy, the blocklist and the Content Filter
    /// stay active.
    case scopedForwarding
    /// The user explicitly approved a full interception bypass for this
    /// network.
    case approvedFullBypass

    /// The wire string accepted by `dns_agent_eval_json` and `dns_captive_eval_json`.
    public var abiWireValue: String {
        switch self {
        case .none:
            return "none"
        case .scopedForwarding:
            return "scoped_forwarding"
        case .approvedFullBypass:
            return "approved_full_bypass"
        }
    }

    fileprivate init?(abiMode: String) {
        switch abiMode {
        case "none":
            self = .none
        case "scoped_forwarding":
            self = .scopedForwarding
        case "approved_full_bypass":
            self = .approvedFullBypass
        default:
            return nil
        }
    }

    /// Derives the mode from the agent's authoritative runtime flags, the only
    /// channel that carries interception state to the App.
    public static func from(
        fullBypassActive: Bool,
        forwarding: Bool,
        dylib: CoreDylib = .shared
    ) -> CaptivePortalCompatibilityMode {
        let op = "compatibility_mode_from_flags"
        let meta: [String: Any] = [
            "op": op,
            "full_bypass_active": fullBypassActive,
            "forwarding": forwarding,
        ]
        if case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let rawMode) = CaptiveOp.string(data, "mode", op: op),
            let mode = CaptivePortalCompatibilityMode(abiMode: rawMode)
        {
            return mode
        }
        // Fail closed for presentation: never report active bypass or forwarding as normal.
        return fullBypassActive ? .approvedFullBypass : (forwarding ? .scopedForwarding : .none)
    }
}
