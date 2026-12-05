// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

struct ContentFilterActivationPolicy: Equatable {
    let blockDohDotEnabled: Bool
    let isEnabled: Bool
    let servicesRunning: Bool
    let dnsProxyEnabled: Bool
    let captiveMode: CaptivePortalCompatibilityMode
    let licenseValid: Bool

    /// Scoped captive forwarding still routes every query through the DNS
    /// Proxy, so DoH/DoT must stay blocked. Only an explicitly approved full
    /// bypass releases the Content Filter.
    var shouldKeepEnabled: Bool {
        shouldKeepEnabled(dylib: .shared)
    }

    func shouldKeepEnabled(dylib: CoreDylib) -> Bool {
        let op = "content_filter_should_keep_enabled"
        let meta: [String: Any] = [
            "op": op,
            "block_doh_dot_enabled": blockDohDotEnabled,
            "is_enabled": isEnabled,
            "services_running": servicesRunning,
            "dns_proxy_enabled": dnsProxyEnabled,
            "captive_mode": captiveMode.abiWireValue,
            "license_valid": licenseValid,
        ]
        return
            (try? AgentOp.run(meta, dylib: dylib)
            .flatMap { ConfigOp.boolean($0, "keep_enabled", op: op) }
            .get()) ?? false
    }
}

struct ContentFilterApprovalRecoveryPolicy: Equatable {
    let proxyNeedsApproval: Bool
    let filterNeedsApproval: Bool
    let shouldEnableContentFilter: Bool
    var restartRequired: Bool = false

    var shouldRetryContentFilterEnable: Bool {
        !restartRequired && !proxyNeedsApproval && !filterNeedsApproval && shouldEnableContentFilter
    }
}

struct DNSProxyApprovalRecoveryPolicy: Equatable {
    let resumeRequested: Bool
    let proxyNeedsApproval: Bool
    let restartRequired: Bool
    let runtimeDNSDesired: Bool
    let protectionActive: Bool
    let isEnablingDNS: Bool
    let isStoppingDNS: Bool

    var shouldResumeDNS: Bool {
        resumeRequested
            && !proxyNeedsApproval
            && !restartRequired
            && runtimeDNSDesired
            && !protectionActive
            && !isEnablingDNS
            && !isStoppingDNS
    }
}
