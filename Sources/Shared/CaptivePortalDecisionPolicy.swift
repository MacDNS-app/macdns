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
        return fullBypassActive ? .approvedFullBypass : (forwarding ? .scopedForwarding : .none)
    }
}

/// A user-granted authorization to bypass interception, bound to one network
/// identity and one short fixed window.
///
/// `grant` is the only constructor a user action uses: the deadline is derived
/// from the grant instant, never from a probe result, so no amount of forged
/// HTTP can extend it.
public struct CaptivePortalFullBypassApproval: Equatable, Sendable {
    /// Fixed lifetime of a granted approval. Long enough to finish a portal
    /// sign-in, short enough that a network the user already left cannot keep
    /// the bypass alive.
    public static let window: TimeInterval = 900

    public let networkIdentity: String
    public let expiresAt: Date

    public init(networkIdentity: String, expiresAt: Date) {
        self.networkIdentity = networkIdentity
        self.expiresAt = expiresAt
    }

    public static func grant(
        networkIdentity: String,
        at now: Date,
        dylib: CoreDylib = .shared
    ) -> CaptivePortalFullBypassApproval {
        let op = "approval_grant"
        let meta: [String: Any] = [
            "op": op,
            "network_identity": networkIdentity,
            "now_epoch_secs": now.timeIntervalSince1970,
        ]
        if case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let grantedIdentity) = CaptiveOp.string(data, "network_identity", op: op),
            case .success(let expiresAtEpochSecs) = CaptiveOp.double(data, "expires_at_epoch_secs", op: op),
            expiresAtEpochSecs.isFinite
        {
            return CaptivePortalFullBypassApproval(
                networkIdentity: grantedIdentity,
                expiresAt: Date(timeIntervalSince1970: expiresAtEpochSecs)
            )
        }
        // Fail closed: an immediately expired approval never authorizes bypass.
        return CaptivePortalFullBypassApproval(networkIdentity: networkIdentity, expiresAt: now)
    }

    public func authorizes(
        networkIdentity: String?,
        at now: Date,
        dylib: CoreDylib = .shared
    ) -> Bool {
        let op = "approval_authorizes"
        let meta: [String: Any] = [
            "op": op,
            "approval_network_identity": self.networkIdentity,
            "approval_expires_at_epoch_secs": expiresAt.timeIntervalSince1970,
            "network_identity": networkIdentity.map { $0 as Any } ?? NSNull(),
            "now_epoch_secs": now.timeIntervalSince1970,
        ]
        if case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let authorized) = CaptiveOp.boolean(data, "authorized", op: op)
        {
            return authorized
        }
        return false
    }
}

/// What has to happen to a full bypass that is already active.
///
/// Entering the bypass is not the only moment the authorization matters: the
/// detector only reports status *changes*, so a portal that keeps answering
/// `.captive` produces no further callbacks and nothing would ever notice that
/// the window lapsed or that the host moved to another network.
public enum CaptiveFullBypassContinuation: Equatable, Sendable {
    /// The approval still covers the attached network and the window.
    case keepBypass
    /// The bypass is active on an approval that no longer holds. Drop the
    /// approval and restore DNS protection.
    case revokeBypass
    /// No bypass is active, but a lapsed approval is still on file and could
    /// authorize a later transition.
    case dropApproval
    case none

    fileprivate init?(abiValue: String) {
        switch abiValue {
        case "keep_bypass":
            self = .keepBypass
        case "revoke_bypass":
            self = .revokeBypass
        case "drop_approval":
            self = .dropApproval
        case "none":
            self = .none
        default:
            return nil
        }
    }
}

/// Decides what a captive-portal probe result is allowed to change.
///
/// The probe is cleartext HTTP against a well-known host, so an on-path
/// attacker controls it completely, including the consecutive confirmations
/// the detector requires. A probe may therefore only select the constrained
/// compatibility mode, which keeps the DNS Proxy, the blocklist and the Content
/// Filter active. Full bypass needs an approval the user granted for this exact
/// network inside a window the probe cannot extend.
public struct CaptivePortalDecisionPolicy: Equatable {
    public let portalSuspected: Bool
    public let networkIdentity: String?
    public let approval: CaptivePortalFullBypassApproval?
    public let now: Date

    public init(
        portalSuspected: Bool,
        networkIdentity: String?,
        approval: CaptivePortalFullBypassApproval?,
        now: Date
    ) {
        self.portalSuspected = portalSuspected
        self.networkIdentity = networkIdentity
        self.approval = approval
        self.now = now
    }

    public var mode: CaptivePortalCompatibilityMode {
        mode(dylib: .shared)
    }

    public func mode(dylib: CoreDylib) -> CaptivePortalCompatibilityMode {
        let op = "decision_policy_mode"
        let meta: [String: Any] = [
            "op": op,
            "portal_suspected": portalSuspected,
            "network_identity": networkIdentity.map { $0 as Any } ?? NSNull(),
            "approval_network_identity": approval.map { $0.networkIdentity as Any } ?? NSNull(),
            "approval_expires_at_epoch_secs": approval.map { $0.expiresAt.timeIntervalSince1970 as Any } ?? NSNull(),
            "now_epoch_secs": now.timeIntervalSince1970,
        ]
        if case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let rawMode) = CaptiveOp.string(data, "mode", op: op),
            let resolved = CaptivePortalCompatibilityMode(abiMode: rawMode)
        {
            return resolved
        }
        // Fail closed: never authorize full bypass when the core is unavailable.
        return portalSuspected ? .scopedForwarding : .none
    }

    /// Re-evaluates an authorization against the live bypass state.
    ///
    /// Called on the approval's deadline and whenever the attached network
    /// moves, so a bypass cannot outlive the grant that authorized it.
    public static func continuation(
        fullBypassActive: Bool,
        networkIdentity: String?,
        approval: CaptivePortalFullBypassApproval?,
        now: Date,
        dylib: CoreDylib = .shared
    ) -> CaptiveFullBypassContinuation {
        let op = "decision_policy_continuation"
        let meta: [String: Any] = [
            "op": op,
            "full_bypass_active": fullBypassActive,
            "network_identity": networkIdentity.map { $0 as Any } ?? NSNull(),
            "approval_network_identity": approval.map { $0.networkIdentity as Any } ?? NSNull(),
            "approval_expires_at_epoch_secs": approval.map { $0.expiresAt.timeIntervalSince1970 as Any } ?? NSNull(),
            "now_epoch_secs": now.timeIntervalSince1970,
        ]
        if case .success(let data) = CaptiveOp.run(meta, dylib: dylib),
            case .success(let rawContinuation) = CaptiveOp.string(data, "continuation", op: op),
            let resolved = CaptiveFullBypassContinuation(abiValue: rawContinuation)
        {
            return resolved
        }
        // Fail closed: revoke an active bypass or drop any lingering approval.
        if fullBypassActive {
            return .revokeBypass
        }
        return approval != nil ? .dropApproval : .none
    }
}
