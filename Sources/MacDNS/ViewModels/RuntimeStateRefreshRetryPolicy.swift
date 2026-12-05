// SPDX-FileCopyrightText: 2025-2026 Marcus Grando
// SPDX-License-Identifier: LicenseRef-FCL-1.0-ALv2

import Foundation
import Shared

struct RuntimeStateRefreshRetryPolicy {
    private static let delays: [UInt64] = [
        1_000_000_000, 2_000_000_000, 4_000_000_000,
        8_000_000_000, 16_000_000_000, 16_000_000_000,
    ]
    private var retriesScheduled = 0
    private let dylib: CoreDylib

    init(dylib: CoreDylib = .shared) {
        self.dylib = dylib
    }

    mutating func reset() {
        retriesScheduled = 0
    }

    mutating func nextDelay(
        for runtimeState: AgentRuntimeState?,
        runtimeDNSDesired: Bool,
        isStoppingDNS: Bool,
        softwareUpdateSuspended: Bool,
        generationsAreCurrent: Bool
    ) -> UInt64? {
        guard runtimeDNSDesired,
            !isStoppingDNS,
            !softwareUpdateSuspended,
            generationsAreCurrent,
            Self.needsRefresh(runtimeState, dylib: dylib),
            retriesScheduled < Self.delays.count
        else { return nil }

        let delay = Self.delays[retriesScheduled]
        retriesScheduled += 1
        return delay
    }

    private static func needsRefresh(_ runtimeState: AgentRuntimeState?, dylib: CoreDylib) -> Bool {
        let op = "runtime_state_needs_refresh"
        let meta: [String: Any] = [
            "op": op,
            "has_state": runtimeState != nil,
            "transition_in_progress": runtimeState?.transitionInProgress ?? false,
            "services_running": runtimeState?.servicesRunning ?? false,
            "captive_portal_detected": runtimeState?.captivePortalDetected ?? false,
            "proxy_interception_state": runtimeState?.proxyInterceptionState ?? NSNull(),
            "proxy_interception_reason": runtimeState?.proxyInterceptionReason ?? NSNull(),
        ]
        return
            (try? AgentOp.run(meta, dylib: dylib)
            .flatMap { ConfigOp.boolean($0, "needs_refresh", op: op) }
            .get()) ?? true
    }
}
