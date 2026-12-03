// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation

public struct AgentRuntimeStateSnapshot: Codable, Equatable, Sendable {
    public let servicesRunning: Bool
    public let captivePortalDetected: Bool
    public let forwarding: Bool
    public let lifecycleGeneration: UInt64
    public let transitionInProgress: Bool
    // Optional so old Agent payloads decode as nil (unknown), which fails closed.
    public let proxyInterceptionState: String?
    public let proxyInterceptionReason: String?
    // CFBundleVersion of the running DNS Proxy provider. nil when unavailable.
    public let proxyProviderVersion: String?
    // True when the Agent's proxy-control XPC link has been failing
    // persistently while the resolver runs (Mach endpoint lost after a sysext
    // replacement race). Optional so old Agent payloads decode as nil.
    public let proxyControlUnreachable: Bool?

    public init(
        servicesRunning: Bool,
        captivePortalDetected: Bool,
        forwarding: Bool,
        lifecycleGeneration: UInt64,
        transitionInProgress: Bool,
        proxyInterceptionState: String? = nil,
        proxyInterceptionReason: String? = nil,
        proxyProviderVersion: String? = nil,
        proxyControlUnreachable: Bool? = nil
    ) {
        self.servicesRunning = servicesRunning
        self.captivePortalDetected = captivePortalDetected
        self.forwarding = forwarding
        self.lifecycleGeneration = lifecycleGeneration
        self.transitionInProgress = transitionInProgress
        self.proxyInterceptionState = proxyInterceptionState
        self.proxyInterceptionReason = proxyInterceptionReason
        self.proxyProviderVersion = proxyProviderVersion
        self.proxyControlUnreachable = proxyControlUnreachable
    }
}
